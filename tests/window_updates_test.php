<?php
/**
 * Firewall updates in the maintenance window (3.130.0, inc/window_updates.php).
 *
 * Run with: tests/lib/make_test_db.sh && DB_NAME=opnsense_fw_test php tests/window_updates_test.php
 *
 * Windows are evaluated at fixed times passed to wu_tick(); an agent's result is simulated by updating
 * firewall_commands, as the agent's report would. The update output with "Please reboot." is the line opnsense-update
 * printed on a production firewall after installing a new base and kernel.
 */

require_once __DIR__ . '/bootstrap.php';
require_once TEST_ROOT . '/inc/bootstrap_agent.php';
require_once TEST_ROOT . '/inc/window_updates.php';

$made = ['fw' => [], 'site' => [], 'cust' => []];
register_shutdown_function(function () use (&$made) {
    foreach ($made['fw'] as $id) {
        foreach (['window_update_jobs', 'update_campaign_targets', 'firewall_commands', 'audit_log'] as $t) {
            try { db()->prepare("DELETE FROM {$t} WHERE firewall_id = ?")->execute([$id]); } catch (Throwable $e) {}
        }
        db()->prepare('DELETE FROM firewalls WHERE id = ?')->execute([$id]);
    }
    db()->exec('DELETE FROM update_campaigns WHERE name LIKE "__wu_test%"');
    foreach ($made['site'] as $id) { db()->prepare('DELETE FROM sites WHERE id = ?')->execute([$id]); }
    foreach ($made['cust'] as $id) { db()->prepare('DELETE FROM customers WHERE id = ?')->execute([$id]); }
});

$_SESSION['user_id'] = 1;
$_SESSION['username'] = 'wu-test';

function wu_t_customer(array $cols = []): int {
    global $made;
    $cols = array_merge(['name' => '__wu_test_c_' . bin2hex(random_bytes(3)), 'is_active' => 1], $cols);
    db()->prepare('INSERT INTO customers (' . implode(',', array_keys($cols)) . ') VALUES (' . implode(',', array_fill(0, count($cols), '?')) . ')')
        ->execute(array_values($cols));
    return $made['cust'][] = (int)db()->lastInsertId();
}
function wu_t_site(int $customer, array $cols = []): int {
    global $made;
    $cols = array_merge(['customer_id' => $customer, 'name' => '__wu_test_s_' . bin2hex(random_bytes(3)), 'is_active' => 1], $cols);
    db()->prepare('INSERT INTO sites (' . implode(',', array_keys($cols)) . ') VALUES (' . implode(',', array_fill(0, count($cols), '?')) . ')')
        ->execute(array_values($cols));
    return $made['site'][] = (int)db()->lastInsertId();
}
function wu_t_fw(?int $site, ?int $customer, array $extra = []): int {
    global $made;
    $name = '__wu_test_fw_' . bin2hex(random_bytes(3)) . '.example';
    $cols = array_merge([
        'hostname' => $name, 'ip_address' => '198.51.100.60', 'hardware_id' => hash('md5', $name . random_bytes(6)),
        'status' => 'online', 'updates_available' => 1, 'site_id' => $site, 'customer_id' => $customer,
        'current_version' => '26.7.10', 'last_checkin' => date('Y-m-d H:i:s'), 'uptime' => '10 days',
        'platform_family' => 'opnsense', 'platform_os_version' => '26.7.10',
        'platform_detection_confidence' => 'high', 'platform_verified_at' => date('Y-m-d H:i:s'),
    ], $extra);
    db()->prepare('INSERT INTO firewalls (' . implode(',', array_keys($cols)) . ') VALUES (' . implode(',', array_fill(0, count($cols), '?')) . ')')
        ->execute(array_values($cols));
    return $made['fw'][] = (int)db()->lastInsertId();
}
function wu_t_job(int $id): array {
    $s = db()->prepare('SELECT * FROM window_update_jobs WHERE id = ?');
    $s->execute([$id]);
    return $s->fetch(PDO::FETCH_ASSOC) ?: [];
}
function wu_t_jobs(int $fw): array {
    $s = db()->prepare('SELECT * FROM window_update_jobs WHERE firewall_id = ? ORDER BY id');
    $s->execute([$fw]);
    return $s->fetchAll(PDO::FETCH_ASSOC);
}
function wu_t_finish(int $commandId, string $status, string $result): void {
    db()->prepare('UPDATE firewall_commands SET status = ?, result = ?, completed_at = NOW() WHERE id = ?')->execute([$status, $result, $commandId]);
}
function wu_t_cmd(int $id): array {
    $s = db()->prepare('SELECT * FROM firewall_commands WHERE id = ?');
    $s->execute([$id]);
    return $s->fetch(PDO::FETCH_ASSOC) ?: [];
}
$utc = new DateTimeZone('UTC');
$at = fn(string $t) => new DateTimeImmutable($t, $utc);
// Saturday 2026-12-19. The test window: Saturdays 01:00-03:00 UTC.
$OPEN = $at('2026-12-19 01:30');
$LATE = $at('2026-12-19 02:50');
$SHUT = $at('2026-12-19 04:00');
$NEXT = $at('2026-12-26 01:05');
$REBOOT_OUT = "OPNMGR_UPDATE_EXIT=0\n--- opnsense-update output (last 80 lines) ---\nInstalling kernel-26.7.11-amd64.txz... done\n"
            . "Installing base-26.7.11-amd64.txz... done\nCleaning obsolete files... done\nPlease reboot.\nFlushing temporary package files... done\nOPNMGR_UPDATE_EXIT=0";
$PKG_OUT = "OPNMGR_UPDATE_EXIT=0\n--- opnsense-update output (last 80 lines) ---\nUpgrading packages... done\nOPNMGR_UPDATE_EXIT=0";

// ---------------------------------------------------------------------------
T::group('Window arithmetic');
$w = ['source' => 'site', 'label' => 'x', 'start' => '01:00', 'end' => '03:00', 'days' => [6], 'tz' => 'UTC'];
$st = wu_window_state($w, $OPEN);
T::ok($st['open'], 'open inside the window on an allowed day');
T::eq('2026-12-19 01:00', $st['opened_at']->format('Y-m-d H:i'), 'the occurrence started at the window start');
T::eq(90, $st['minutes_left'], 'minutes left until the end');
T::eq('2026-12-26 01:00', $st['next_open']->format('Y-m-d H:i'), 'next opening is a week later');
T::ok(!wu_window_state($w, $SHUT)['open'], 'closed after the end');
T::ok(!wu_window_state($w, $at('2026-12-20 01:30'))['open'], 'closed on a day that is not listed');
$night = ['source' => 'site', 'label' => '', 'start' => '23:00', 'end' => '02:00', 'days' => [5], 'tz' => 'UTC'];
$ns = wu_window_state($night, $at('2026-12-19 01:00'));
T::ok($ns['open'], 'a window past midnight is still open the next morning (the days name the start day)');
T::eq('2026-12-18 23:00', $ns['opened_at']->format('Y-m-d H:i'), 'it opened the evening before');
T::ok(!wu_window_state($night, $at('2026-12-19 23:30'))['open'], 'and does not open on a day that is not listed');
$daily = ['source' => 'customer', 'label' => '', 'start' => '02:00', 'end' => '04:00', 'days' => [], 'tz' => 'UTC'];
T::ok(wu_window_state($daily, $at('2026-12-16 03:00'))['open'], 'no days means every day');
$ny = ['source' => 'site', 'label' => '', 'start' => '02:30', 'end' => '05:00', 'days' => [], 'tz' => 'America/New_York'];
T::ok(wu_window_state($ny, $at('2026-12-19 08:00'))['open'], 'times are read in the window\'s timezone (03:00 in New York is 08:00 UTC)');
T::ok(!wu_window_state($ny, $at('2026-12-19 03:00'))['open'], '03:00 UTC is 22:00 in New York: closed');
$dst = wu_window_state(['source' => 'site', 'label' => '', 'start' => '04:00', 'end' => '05:00', 'days' => [], 'tz' => 'America/New_York'], $at('2027-03-13 12:00'));
T::eq('2027-03-14 04:00 EDT', $dst['next_open']->format('Y-m-d H:i T'), 'the next opening keeps the local time across the clock change');

// ---------------------------------------------------------------------------
T::group('Window and policy resolution');
$custWin = wu_t_customer(['maintenance_window_start' => '05:00:00', 'maintenance_window_end' => '06:00:00', 'timezone' => 'UTC']);
$siteWin = wu_t_site($custWin, ['maintenance_window_start' => '01:00:00', 'maintenance_window_end' => '03:00:00', 'maintenance_window_days' => '6', 'timezone' => 'UTC']);
$siteNone = wu_t_site($custWin);
$a = wu_t_fw($siteWin, $custWin);
$b = wu_t_fw($siteNone, $custWin);
$custBare = wu_t_customer();
$c = wu_t_fw(null, $custBare);
T::eq('site', wu_window_from_row(wu_firewall_row($a))['source'], 'the site window beats the customer window');
T::eq('customer', wu_window_from_row(wu_firewall_row($b))['source'], 'without a site window the customer window applies');
T::ok(wu_window_from_row(wu_firewall_row($c)) === null, 'no window anywhere: none');
$p = wu_policy_from_row(wu_firewall_row($a));
T::ok(!$p['auto'] && $p['auto_source'] === 'default', 'automatic updates are off unless switched on');
wu_set_policy('customer', $custWin, true, false);
$p = wu_policy_from_row(wu_firewall_row($a));
T::ok($p['auto'] && $p['auto_source'] === 'customer', 'switched on for the customer, a firewall inherits it');
wu_set_policy('site', $siteWin, false, null);
T::ok(!wu_policy_from_row(wu_firewall_row($a))['auto'], 'the site setting beats the customer setting');
wu_set_policy('firewall', $a, true, true);
$p = wu_policy_from_row(wu_firewall_row($a));
T::ok($p['auto'] && $p['reboot'] && $p['auto_source'] === 'firewall', 'the firewall setting beats both');
wu_set_policy('firewall', $a, null, null);
wu_set_policy('site', $siteWin, null, null);
wu_set_policy('customer', $custWin, null, null);
T::ok(!wu_policy_from_row(wu_firewall_row($a))['auto'], 'back to inherit everywhere: off');
T::ok(!wu_set_policy('nonsense', 1, true, true)['ok'], 'an unknown scope is refused');

// ---------------------------------------------------------------------------
T::group('Scheduling and cancelling');
T::ok(!wu_schedule($c, false)['ok'], 'a firewall with no window cannot be scheduled');
T::ok(str_contains(wu_schedule($c, false)['error'], 'no maintenance window'), 'and the operator is told why');
$s1 = wu_schedule($a, false);
T::ok($s1['ok'], 'scheduled for the next window');
T::eq('pending', wu_t_job($s1['id'])['status'], 'the job waits');
T::ok(!wu_schedule($a, true)['ok'], 'a second job for the same firewall is refused while one is active');
T::ok(wu_cancel($s1['id'])['ok'], 'a waiting job can be cancelled');
T::eq('cancelled', wu_t_job($s1['id'])['status'], 'it is cancelled');
T::ok(!wu_cancel($s1['id'])['ok'], 'a cancelled job cannot be cancelled again');
$audit = db()->prepare("SELECT COUNT(*) FROM audit_log WHERE firewall_id = ? AND action IN ('update.window.schedule','update.window.cancel')");
$audit->execute([$a]);
T::eq(2, (int)$audit->fetchColumn(), 'scheduling and cancelling are audited');

// ---------------------------------------------------------------------------
T::group('Dispatch only inside the window');
$j = wu_schedule($a, false)['id'];
wu_tick($SHUT);
$job = wu_t_job($j);
T::eq('pending', $job['status'], 'outside the window it waits');
T::ok(str_contains((string)$job['hold_reason'], 'Waiting for the maintenance window'), 'with the reason and the next opening');
wu_tick($LATE);
T::ok(str_contains((string)wu_t_job($j)['hold_reason'], 'minutes of the window left'), 'with too little of the window left it does not start');
T::eq('pending', wu_t_job($j)['status'], 'and keeps waiting');
$r = wu_tick($OPEN);
$job = wu_t_job($j);
T::eq('dispatched', $job['status'], 'inside the window it is dispatched');
T::ok($r['dispatched'] >= 1, 'the tick reports the dispatch');
$cmd = wu_t_cmd((int)$job['command_id']);
T::eq('install_updates', $cmd['action'], 'the tracked install_updates command is queued');
T::eq(0, (int)$cmd['is_raw'], 'as a structured action');
T::eq('2026-12-19 01:00:00', (new DateTimeImmutable($job['window_opened_at']))->setTimezone($utc)->format('Y-m-d H:i:s'), 'the occurrence is recorded');
wu_tick($OPEN);
T::eq(1, (int)db()->query('SELECT COUNT(*) FROM firewall_commands WHERE firewall_id = ' . $a . " AND action = 'install_updates'")->fetchColumn(), 'a second tick does not queue it again');

T::group('Result without a reboot');
wu_t_finish((int)$job['command_id'], 'completed', $PKG_OUT);
db()->prepare('UPDATE firewalls SET current_version = "26.7.11", updates_available = 0 WHERE id = ?')->execute([$a]);
wu_tick($OPEN);
$job = wu_t_job($j);
T::eq('succeeded', $job['status'], 'a successful update without "Please reboot." succeeds');
T::ok(str_contains((string)$job['result'], 'no reboot needed'), 'and says no reboot was needed');
T::eq('26.7.11', $job['version_after'], 'the version after is recorded');
T::eq(0, (int)db()->query('SELECT COUNT(*) FROM firewall_commands WHERE firewall_id = ' . $a . " AND action = 'reboot'")->fetchColumn(), 'no reboot is queued');

T::group('Failure');
db()->prepare('UPDATE firewalls SET updates_available = 1 WHERE id = ?')->execute([$a]);
$j = wu_schedule($a, true)['id'];
wu_tick($OPEN);
wu_t_finish((int)wu_t_job($j)['command_id'], 'completed', "OPNMGR_UPDATE_EXIT=1\npkg: repository unavailable\nOPNMGR_UPDATE_EXIT=1");
wu_tick($OPEN);
$job = wu_t_job($j);
T::eq('failed', $job['status'], 'a non-zero updater exit fails the job, even though the agent reported "completed"');
T::ok(str_contains((string)$job['result'], 'exit 1'), 'with the exit code');
T::eq('failed', db()->query('SELECT last_update_result FROM firewalls WHERE id = ' . $a)->fetchColumn(), 'and on the firewall');

T::group('Reboot when the update needs one and the job allows it');
$j = wu_schedule($a, true)['id'];
wu_tick($OPEN);
wu_t_finish((int)wu_t_job($j)['command_id'], 'completed', $REBOOT_OUT);
wu_tick($OPEN);
$job = wu_t_job($j);
T::eq('rebooting', $job['status'], '"Please reboot." with reboot allowed queues a reboot in the same pass');
$rc = wu_t_cmd((int)$job['reboot_command_id']);
T::eq('reboot', $rc['action'], 'a structured reboot command');
T::ok(str_contains($rc['command'], 'shutdown -r +1'), 'with a one-minute delay');
wu_tick($OPEN);
T::eq('rebooting', wu_t_job($j)['status'], 'it stays rebooting until the firewall is back');
wu_t_finish((int)$job['reboot_command_id'], 'completed', 'Shutdown scheduled');
db()->prepare('UPDATE window_update_jobs SET reboot_at = NOW() - INTERVAL 5 MINUTE WHERE id = ?')->execute([$j]);
db()->prepare('UPDATE firewalls SET uptime = "2 mins", last_checkin = NOW() WHERE id = ?')->execute([$a]);
wu_tick($OPEN);
$job = wu_t_job($j);
T::eq('succeeded', $job['status'], 'a check-in after booting again completes the job');
T::ok(str_contains((string)$job['result'], 'Rebooted'), 'and says so');

T::group('Reboot needed but not allowed');
db()->prepare('UPDATE firewalls SET updates_available = 1, uptime = "10 days" WHERE id = ?')->execute([$a]);
$j = wu_schedule($a, false)['id'];
wu_tick($OPEN);
wu_t_finish((int)wu_t_job($j)['command_id'], 'completed', $REBOOT_OUT);
wu_tick($OPEN);
$job = wu_t_job($j);
T::eq('succeeded', $job['status'], 'the install succeeds');
T::ok(str_contains((string)$job['result'], 'reboot it yourself'), 'and the operator is told the reboot is theirs');
T::ok($job['reboot_command_id'] === null, 'no reboot is queued');

T::group('A reboot never runs outside the window');
db()->prepare('UPDATE firewalls SET updates_available = 1 WHERE id = ?')->execute([$a]);
$j = wu_schedule($a, true)['id'];
wu_tick($OPEN);
wu_t_finish((int)wu_t_job($j)['command_id'], 'completed', $REBOOT_OUT);
wu_tick($SHUT);
$job = wu_t_job($j);
T::eq('reboot_wait', $job['status'], 'finished after the window closed: the reboot waits');
T::ok(str_contains((string)$job['hold_reason'], 'next maintenance window'), 'for the next window');
T::ok($job['reboot_command_id'] === null, 'nothing is queued');
wu_tick($NEXT);
T::eq('rebooting', wu_t_job($j)['status'], 'the next window reboots it');
db()->prepare('UPDATE window_update_jobs SET reboot_at = NOW() - INTERVAL 50 MINUTE WHERE id = ?')->execute([$j]);
wu_tick($NEXT);
$job = wu_t_job($j);
T::eq('failed', $job['status'], 'not back within 45 minutes of the reboot: failed');
T::ok(str_contains((string)$job['result'], 'Not back'), 'with the reason');

T::group('Holds and skips');
db()->prepare('UPDATE firewalls SET updates_available = 1, status = "offline" WHERE id = ?')->execute([$a]);
$j = wu_schedule($a, false)['id'];
wu_tick($OPEN);
T::eq('Firewall is offline', wu_t_job($j)['hold_reason'], 'an offline firewall is held');
db()->prepare('UPDATE firewalls SET status = "online", updates_available = 0 WHERE id = ?')->execute([$a]);
wu_tick($OPEN);
T::eq('skipped', wu_t_job($j)['status'], 'with no update available the job is skipped');
db()->prepare('UPDATE firewalls SET updates_available = 1 WHERE id = ?')->execute([$a]);
db()->prepare("INSERT INTO firewall_commands (firewall_id, command, description, action, is_raw, risk_level, status) VALUES (?, 'x', 'manual update', 'install_updates', 0, 'HIGH', 'pending')")->execute([$a]);
$manual = ['command_id' => (int)db()->lastInsertId()];
$j = wu_schedule($a, false)['id'];
wu_tick($OPEN);
T::ok(str_contains((string)wu_t_job($j)['hold_reason'], 'Another update is already queued'), 'an update already queued holds the job');
db()->prepare('UPDATE firewall_commands SET status = "cancelled" WHERE id = ?')->execute([$manual['command_id']]);
db()->prepare("INSERT INTO update_campaigns (name, operation, status, current_ring) VALUES ('__wu_test_campaign', 'install', 'running', 'production')")->execute();
$camp = (int)db()->lastInsertId();
db()->prepare("INSERT INTO update_campaign_targets (campaign_id, firewall_id, ring, status) VALUES (?, ?, 'production', 'dispatched')")->execute([$camp, $a]);
wu_tick($OPEN);
T::ok(str_contains((string)wu_t_job($j)['hold_reason'], 'Update campaign'), 'a running campaign updating the firewall holds the job');
db()->prepare('UPDATE update_campaigns SET status = "completed" WHERE id = ?')->execute([$camp]);
wu_tick($OPEN);
$job = wu_t_job($j);
T::eq('dispatched', $job['status'], 'once the campaign is done it runs');
db()->prepare('UPDATE firewall_commands SET created_at = NOW() - INTERVAL 13 HOUR WHERE id = ?')->execute([$job['command_id']]);
wu_tick($OPEN);
$job = wu_t_job($j);
T::eq('failed', $job['status'], 'no result from the agent for 12 hours fails the job');

T::group('HA partners are never updated together');
$h1 = wu_t_fw($siteWin, $custWin, ['carp_enabled' => 1, 'carp_state' => 'BACKUP']);
$h2 = wu_t_fw($siteWin, $custWin, ['carp_enabled' => 1, 'carp_state' => 'BACKUP', 'ha_peer_firewall_id' => $h1]);
db()->prepare('UPDATE firewalls SET ha_peer_firewall_id = ? WHERE id = ?')->execute([$h2, $h1]);
$jh1 = wu_schedule($h1, false)['id'];
$jh2 = wu_schedule($h2, false)['id'];
wu_tick($OPEN);
$states = [wu_t_job($jh1)['status'], wu_t_job($jh2)['status']];
sort($states);
T::eq(['dispatched', 'pending'], $states, 'one member is dispatched, the other waits');
$held = wu_t_job($jh1)['status'] === 'pending' ? wu_t_job($jh1) : wu_t_job($jh2);
T::ok(str_contains((string)$held['hold_reason'], 'HA partner'), 'with the HA reason');

T::group('Automatic updates');
$auto = wu_t_fw($siteWin, $custWin);
wu_tick($OPEN);
T::eq([], wu_t_jobs($auto), 'with the policy off nothing is created');
wu_set_policy('firewall', $auto, true, false);
wu_tick($SHUT);
T::eq([], wu_t_jobs($auto), 'with the policy on but the window closed nothing is created');
$r = wu_tick($OPEN);
$jobs = wu_t_jobs($auto);
T::eq(1, count($jobs), 'in the window one automatic job is created');
T::eq('automatic', $jobs[0]['kind'], 'of kind automatic');
T::eq('dispatched', $jobs[0]['status'], 'and dispatched');
wu_t_finish((int)$jobs[0]['command_id'], 'completed', "OPNMGR_UPDATE_EXIT=1\nOPNMGR_UPDATE_EXIT=1");
wu_tick($OPEN);
wu_tick($OPEN);
T::eq(1, count(wu_t_jobs($auto)), 'after a failure it is not retried in the same window');
wu_tick($NEXT);
$jobs = wu_t_jobs($auto);
T::eq(2, count($jobs), 'the next window tries again');
T::eq('dispatched', $jobs[1]['status'], 'and dispatches');
wu_t_finish((int)$jobs[1]['command_id'], 'completed', $PKG_OUT);
db()->prepare('UPDATE firewalls SET updates_available = 0 WHERE id = ?')->execute([$auto]);
wu_tick($NEXT);
T::eq('succeeded', wu_t_jobs($auto)[1]['status'], 'and succeeds');
wu_tick($at('2027-01-02 01:30'));
T::eq(2, count(wu_t_jobs($auto)), 'up to date: no job in later windows');

$auto2 = wu_t_fw($siteWin, $custWin, ['status' => 'offline']);
wu_set_policy('firewall', $auto2, true, false);
wu_tick($OPEN);
$jobs = wu_t_jobs($auto2);
T::eq('pending', $jobs[0]['status'] ?? null, 'an offline firewall\'s automatic job waits');
wu_tick($SHUT);
$jobs = wu_t_jobs($auto2);
T::eq('skipped', $jobs[0]['status'], 'and is skipped when the window closes');
T::ok(str_contains((string)$jobs[0]['result'], 'window closed'), 'with the reason');

T::group('Pages: who may do what');
$csrf = str_repeat('c', 64);
$users = [];
$sessionAs = function (string $role) use (&$users, $csrf): array {
    db()->prepare('INSERT INTO users (username, password, role, is_active) VALUES (?,?,?,1)')
        ->execute(['__wu_test_' . $role . bin2hex(random_bytes(3)), 'x', $role]);
    $id = (int)db()->lastInsertId();
    $users[] = $id;
    return ['user_id' => $id, 'username' => 'u' . $id, 'role' => $role, 'session_version' => 0,
            'login_time' => time(), 'last_activity' => time(), 'last_regenerated' => time(), 'csrf_token' => $csrf];
};
register_shutdown_function(function () use (&$users) {
    foreach ($users as $u) { db()->prepare('DELETE FROM users WHERE id = ?')->execute([$u]); }
});
$pg = wu_t_fw($siteWin, $custWin);
$jobsOf = fn(int $fw) => (int)db()->query('SELECT COUNT(*) FROM window_update_jobs WHERE firewall_id = ' . $fw)->fetchColumn();
$ro = $sessionAs('readonly');
$tech = $sessionAs('technician');

$r = call_endpoint('firewall_details.php', ['method' => 'POST', 'session' => $ro, 'get' => ['id' => $pg],
    'post' => ['window_update_action' => '1', 'wu_op' => 'schedule', 'csrf' => $csrf]]);
T::eq(0, $jobsOf($pg), 'firewall page, readonly: nothing is scheduled');
T::ok(str_contains($r['body'], 'permission to install updates'), 'and is told why');
$r = call_endpoint('firewall_details.php', ['method' => 'POST', 'session' => $ro, 'get' => ['id' => $pg],
    'post' => ['window_update_action' => '1', 'wu_op' => 'policy', 'auto' => 'on', 'csrf' => $csrf]]);
T::ok(db()->query('SELECT window_auto_update FROM firewalls WHERE id = ' . $pg)->fetchColumn() === null, 'firewall page, readonly: the policy is unchanged');

$r = call_endpoint('firewall_details.php', ['method' => 'POST', 'session' => $tech, 'get' => ['id' => $pg],
    'post' => ['window_update_action' => '1', 'wu_op' => 'schedule', 'reboot_if_required' => '1', 'csrf' => $csrf]]);
T::eq(1, $jobsOf($pg), 'firewall page, technician: scheduled');
T::eq(1, (int)db()->query('SELECT reboot_if_required FROM window_update_jobs WHERE firewall_id = ' . $pg)->fetchColumn(), 'with the reboot choice');
T::ok(str_contains($r['body'], 'Updates in the maintenance window') && str_contains($r['body'], 'waiting for window'), 'the card shows the waiting job');
$pgJob = (int)db()->query('SELECT id FROM window_update_jobs WHERE firewall_id = ' . $pg)->fetchColumn();
$r = call_endpoint('firewall_details.php', ['method' => 'POST', 'session' => $tech, 'get' => ['id' => $a],
    'post' => ['window_update_action' => '1', 'wu_op' => 'cancel', 'job_id' => (string)$pgJob, 'csrf' => $csrf]]);
T::eq('pending', wu_t_job($pgJob)['status'], 'a job cannot be cancelled from another firewall\'s page');
call_endpoint('firewall_details.php', ['method' => 'POST', 'session' => $tech, 'get' => ['id' => $pg],
    'post' => ['window_update_action' => '1', 'wu_op' => 'cancel', 'job_id' => (string)$pgJob, 'csrf' => $csrf]]);
T::eq('cancelled', wu_t_job($pgJob)['status'], 'cancelled from its own page');
call_endpoint('firewall_details.php', ['method' => 'POST', 'session' => $tech, 'get' => ['id' => $pg],
    'post' => ['window_update_action' => '1', 'wu_op' => 'policy', 'auto' => 'on', 'reboot' => 'off', 'csrf' => $csrf]]);
$pol = db()->query('SELECT window_auto_update, window_auto_reboot FROM firewalls WHERE id = ' . $pg)->fetch(PDO::FETCH_NUM);
T::eq(['1', '0'], array_map('strval', $pol), 'technician sets the firewall policy');
call_endpoint('firewall_details.php', ['method' => 'POST', 'session' => $tech, 'get' => ['id' => $pg],
    'post' => ['window_update_action' => '1', 'wu_op' => 'policy', 'auto' => 'inherit', 'reboot' => 'inherit', 'csrf' => $csrf]]);
T::ok(db()->query('SELECT window_auto_update FROM firewalls WHERE id = ' . $pg)->fetchColumn() === null, 'and back to inherit');
$r = call_endpoint('firewall_details.php', ['method' => 'GET', 'session' => $ro, 'get' => ['id' => $pg]]);
T::ok(str_contains($r['body'], 'Updates in the maintenance window') && !str_contains($r['body'], 'Install in next window'), 'readonly sees the card without the forms');

$r = call_endpoint('fleet_updates.php', ['method' => 'POST', 'session' => $ro, 'post' => ['schedule_window' => '1', 'targets' => [(string)$pg], 'csrf' => $csrf]]);
T::eq(1, $jobsOf($pg), 'Fleet updates, readonly: nothing is scheduled');
$r = call_endpoint('fleet_updates.php', ['method' => 'POST', 'session' => $tech, 'post' => ['schedule_window' => '1', 'targets' => [(string)$pg, (string)$c], 'csrf' => $csrf]]);
T::eq(2, $jobsOf($pg), 'Fleet updates, technician: the selection is scheduled');
T::ok(str_contains($r['body'], '1 scheduled for the next maintenance window') && str_contains($r['body'], 'no maintenance window'), 'a firewall without a window is reported, not scheduled');
T::ok(str_contains($r['body'], 'Maintenance-window updates'), 'the page lists maintenance-window updates');

$r = call_endpoint('sites.php', ['method' => 'POST', 'session' => $tech, 'post' => ['action' => 'save', 'csrf' => $csrf, 'site_id' => (string)$siteNone,
    'customer_id' => (string)$custWin, 'name' => 'renamed site', 'maintenance_window_start' => '02:00', 'maintenance_window_end' => '04:00',
    'maintenance_window_days' => ['0', '6'], 'is_active' => '1', 'wu_policy_form' => '1', 'window_auto_update' => 'on', 'window_auto_reboot' => 'off']]);
$site = db()->query('SELECT maintenance_window_days, window_auto_update, window_auto_reboot FROM sites WHERE id = ' . $siteNone)->fetch(PDO::FETCH_NUM);
T::eq(['0,6', '1', '0'], array_map('strval', $site), 'sites page: window days and automatic policy saved');
$r = call_endpoint('customers.php', ['method' => 'POST', 'session' => $tech, 'post' => ['edit_site' => '1', 'csrf' => $csrf, 'site_id' => (string)$siteNone,
    'customer_id' => (string)$custWin, 'name' => 'renamed site', 'maintenance_window_start' => '02:00', 'maintenance_window_end' => '04:00',
    'maintenance_window_days' => ['6'], 'is_active' => '1', 'wu_policy_form' => '1', 'window_auto_update' => 'inherit', 'window_auto_reboot' => 'inherit']]);
$site = db()->query('SELECT maintenance_window_days, window_auto_update FROM sites WHERE id = ' . $siteNone)->fetch(PDO::FETCH_NUM);
T::eq('6', (string)$site[0], 'customers page: editing a site keeps its window days (they used to reset to every day)');
T::ok($site[1] === null, 'and the policy goes back to inherit');
$r = call_endpoint('customers.php', ['method' => 'GET', 'session' => $tech]);
T::ok(str_contains($r['body'], 'name="maintenance_window_days[]"') && str_contains($r['body'], 'window_auto_update'), 'the customer forms carry the days and the policy');
$r = call_endpoint('customers.php', ['method' => 'GET', 'session' => $ro]);
T::ok(!str_contains($r['body'], 'name="window_auto_update"'), 'readonly is not offered the policy');

T::group('Wiring');
$cron = file_get_contents(TEST_ROOT . '/cron/fleet_update_dispatch.php');
T::ok(str_contains($cron, 'wu_tick()') && str_contains($cron, "window_updates.php"), 'the five-minute fleet update job runs wu_tick()');
$page = file_get_contents(TEST_ROOT . '/firewall_details.php');
T::ok(str_contains($page, "can('update.install')") && str_contains($page, 'window_update_action'), 'the firewall page gates window actions on update.install');
$fleet = file_get_contents(TEST_ROOT . '/fleet_updates.php');
T::ok(str_contains($fleet, 'schedule_window') && str_contains($fleet, 'wu_schedule('), 'Fleet updates schedules a selection for the next window');
foreach (['sites.php', 'customers.php'] as $f) {
    T::ok(str_contains(file_get_contents(TEST_ROOT . '/' . $f), 'window_auto_update'), "{$f} offers the automatic policy");
}

exit(T::summary());
