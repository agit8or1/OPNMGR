<?php
/**
 * Update campaigns move without anyone watching the page (campaign_tick()).
 *
 * Run with: tests/lib/make_test_db.sh && DB_NAME=opnsense_fw_test php tests/campaign_tick_test.php
 *
 * Before 3.82.0 campaign dispatch ran only on a page view or POST of
 * fleet_updates.php, auto_progress was stored and displayed but read by
 * nothing, and no campaign was ever marked completed. Commands are completed
 * here by updating firewall_commands, as an agent's result would.
 */

require_once __DIR__ . '/bootstrap.php';
require_once TEST_ROOT . '/inc/bootstrap_agent.php';

// fleet_update_setting() caches settings on first read; set the soak first.
$prevSoak = db()->query("SELECT `value` FROM settings WHERE `name` = 'update_ring_soak_hours'")->fetchColumn();
db()->exec("INSERT INTO settings (`name`, `value`) VALUES ('update_ring_soak_hours', '0') ON DUPLICATE KEY UPDATE `value` = '0'");

require_once TEST_ROOT . '/inc/fleet_updates.php';

$fws = [];
register_shutdown_function(function () use (&$fws, $prevSoak) {
    foreach ($fws as $id) {
        foreach (['update_campaign_targets', 'firewall_commands', 'audit_log'] as $t) {
            try { db()->prepare("DELETE FROM {$t} WHERE firewall_id = ?")->execute([$id]); } catch (Throwable $e) {}
        }
        db()->prepare('DELETE FROM firewalls WHERE id = ?')->execute([$id]);
    }
    db()->exec('DELETE FROM update_campaigns WHERE name LIKE "__test_tick%"');
    if ($prevSoak === false) {
        db()->exec("DELETE FROM settings WHERE `name` = 'update_ring_soak_hours'");
    } else {
        db()->prepare("UPDATE settings SET `value` = ? WHERE `name` = 'update_ring_soak_hours'")->execute([$prevSoak]);
    }
});

$_SESSION['user_id'] = 1;
$_SESSION['username'] = 'tick-test';

function fw(string $name, string $ring, array $extra = []): int {
    global $fws;
    $cols = array_merge([
        'hostname' => $name, 'ip_address' => '198.51.100.40', 'hardware_id' => hash('md5', $name . random_bytes(6)),
        'status' => 'online', 'updates_available' => 1, 'update_ring' => $ring,
        'platform_family' => 'opnsense', 'platform_os_version' => '26.7.8',
        'platform_detection_confidence' => 'high', 'platform_verified_at' => date('Y-m-d H:i:s'),
    ], $extra);
    db()->prepare('INSERT INTO firewalls (' . implode(',', array_keys($cols)) . ') VALUES (' . implode(',', array_fill(0, count($cols), '?')) . ')')
        ->execute(array_values($cols));
    return $fws[] = (int)db()->lastInsertId();
}
function finish_commands(int $campaignId, string $status = 'completed'): void {
    db()->prepare("UPDATE firewall_commands c JOIN update_campaign_targets t ON t.command_id = c.id
                      SET c.status = ?, c.result = 'ok' WHERE t.campaign_id = ? AND t.status = 'dispatched'")
        ->execute([$status, $campaignId]);
    // A finished ring must have soaked; with soak 0 any completion qualifies.
}
function campaign_row(int $id): array {
    $s = db()->prepare('SELECT * FROM update_campaigns WHERE id = ?');
    $s->execute([$id]);
    return $s->fetch(PDO::FETCH_ASSOC);
}
function targets(int $id, string $ring): array {
    $s = db()->prepare('SELECT status FROM update_campaign_targets WHERE campaign_id = ? AND ring = ?');
    $s->execute([$id, $ring]);
    return $s->fetchAll(PDO::FETCH_COLUMN);
}

$canary = fw('__test_tick_canary__', 'canary');
$pilot  = fw('__test_tick_pilot__', 'pilot');

T::group('Auto-progress advances a clean ring');
$c = campaign_create(['name' => '__test_tick_auto__', 'operation' => 'install', 'auto_progress' => 1, 'respect_maintenance' => 0], [$canary, $pilot]);
T::ok($c['ok'], 'campaign created');
$cid = $c['id'];
T::ok(campaign_start_ring($cid, 'canary')['ok'], 'canary started');
$t1 = campaign_tick($cid);
T::eq(1, $t1['dispatched'], 'the tick dispatches the canary target');
T::eq(['pending'], targets($cid, 'pilot'), 'pilot is untouched while canary is in flight');
finish_commands($cid);
$t2 = campaign_tick($cid);
T::eq('pilot', $t2['advanced'], 'a clean, soaked canary advances to pilot unattended');
T::eq('pilot', campaign_row($cid)['current_ring'], 'current ring is pilot');
T::eq(['dispatched'], targets($cid, 'pilot'), 'and the pilot target is dispatched in the same tick');
finish_commands($cid);
$t3 = campaign_tick($cid);
T::ok($t3['completed'], 'the last ring finishing completes the campaign');
T::eq('completed', campaign_row($cid)['status'], 'status is completed');
T::ok(campaign_row($cid)['completed_at'] !== null, 'completed_at is recorded');
T::eq('not running', campaign_tick($cid)['note'], 'a completed campaign is left alone');

T::group('Without auto-progress the tick never advances');
$c2 = campaign_create(['name' => '__test_tick_manual__', 'operation' => 'install', 'respect_maintenance' => 0], [$canary, $pilot]);
campaign_start_ring($c2['id'], 'canary');
campaign_tick($c2['id']);
finish_commands($c2['id']);
$m = campaign_tick($c2['id']);
T::eq(null, $m['advanced'], 'no automatic advance');
T::ok(str_contains($m['note'], 'waiting for an operator'), 'it says it is waiting for an operator');
T::eq('canary', campaign_row($c2['id'])['current_ring'], 'still on canary');
T::eq('running', campaign_row($c2['id'])['status'], 'not completed while a ring is unstarted');

T::group('A failed ring never auto-progresses');
$c3 = campaign_create(['name' => '__test_tick_fail__', 'operation' => 'install', 'auto_progress' => 1, 'respect_maintenance' => 0], [$canary, $pilot]);
campaign_start_ring($c3['id'], 'canary');
campaign_tick($c3['id']);
finish_commands($c3['id'], 'failed');
$f = campaign_tick($c3['id']);
T::eq(null, $f['advanced'], 'no advance after a failure');
T::ok(str_contains($f['note'], 'failed'), 'the note names the failure');
T::eq(['pending'], targets($c3['id'], 'pilot'), 'pilot is never dispatched');

T::group('Held targets are retried');
$off = fw('__test_tick_offline__', 'canary', ['status' => 'offline']);
$c4 = campaign_create(['name' => '__test_tick_held__', 'operation' => 'install', 'respect_maintenance' => 0], [$off]);
campaign_start_ring($c4['id'], 'canary');
$h = campaign_tick($c4['id']);
T::eq(1, $h['held'], 'an offline firewall is held');
db()->prepare('UPDATE firewalls SET status = "online" WHERE id = ?')->execute([$off]);
$h2 = campaign_tick($c4['id']);
T::eq(1, $h2['dispatched'], 'once it is back online the next tick dispatches it');

T::group('Scheduled');
$cron = (string)file_get_contents(TEST_ROOT . '/cron/fleet_update_dispatch.php');
T::ok(str_contains($cron, 'campaign_tick(') && str_contains($cron, "cron_run_begin('fleet_update_dispatch')"), 'the cron job ticks every running campaign and records its run');
$reg = db()->query("SELECT script_path FROM scheduled_tasks WHERE task_name = 'fleet_update_dispatch'")->fetchColumn();
T::eq('cron/fleet_update_dispatch.php', $reg, 'the job is registered in scheduled_tasks');

exit(T::summary());
