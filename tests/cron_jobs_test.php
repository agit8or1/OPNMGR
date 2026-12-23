<?php
/**
 * The scheduled jobs in cron/ and the maintenance scripts in scripts/, run as the processes cron runs.
 *
 * Run with: tests/lib/make_test_db.sh && DB_NAME=opnsense_fw_test php tests/cron_jobs_test.php
 *
 * Until this suite, 13 of the 14 files in cron/ were never loaded by a test: the suites called the inc/ functions the
 * jobs use, not the jobs. Each job here runs as `php <job>` against fixtures in the test database and is checked for
 * what it changed and what it recorded in scheduled_tasks. Programs a job shells out to (ss, curl, ssh, ps, sudo,
 * timeout) are stubs first on PATH (tests/lib/cli_jobs.php) that log their arguments; nothing is contacted.
 *
 * Regressions pinned here:
 *  - cleanup_stuck_commands.php cancelled every command for a firewall offline for 24 hours, undoing the 3.47.0 rule
 *    that a command for an offline firewall is held (up to 7 days): a recovery command queued for a firewall down
 *    for a day was cancelled within the hour.
 *  - monitor_agent_health.php returned every command 'sent' for 30 minutes to 'pending', including reboots and agent
 *    installs, which cannot report back - so they were delivered again (the loop agent_checkin.php closed in 3.47.0).
 *  - tunnel_health_monitor.php wrote keys to /var/www/opnsense/keys whatever the installation directory, and a lock
 *    file it could not open was a TypeError instead of a recorded failure.
 */

require_once __DIR__ . '/bootstrap.php';
require_once TEST_ROOT . '/inc/bootstrap_agent.php';
require_once TEST_ROOT . '/inc/crypto.php';
require_once TEST_ROOT . '/inc/agent_commands.php';
require_once __DIR__ . '/lib/cli_jobs.php';

$tag = '__covcron_' . bin2hex(random_bytes(3));
$tmp = sys_get_temp_dir() . '/covcron-' . getmypid() . '-' . bin2hex(random_bytes(3));
mkdir($tmp, 0700, true);
$asRoot = function_exists('posix_geteuid') && posix_geteuid() === 0;

$jobs = ['cleanup_stuck_commands', 'monitor_agent_health', 'tunnel_health_monitor', 'emergency_reconcile', 'vpn_topology_refresh',
         'prune_telemetry', 'cleanup_old_reports', 'report_run', 'report_prune', 'policy_compliance', 'policy_reconcile',
         'exposure_assess', 'fleet_update_dispatch'];
$restoreTasks = job_save_task_rows($jobs);
$keysDir = TEST_ROOT . '/keys';
$keysDirExisted = is_dir($keysDir);
$keysBefore = $keysDirExisted ? (glob("{$keysDir}/*") ?: []) : [];
$made = ['firewalls' => [], 'commands' => [], 'blocks' => [], 'campaigns' => [], 'reports' => [], 'jobs' => [], 'customers' => []];

register_shutdown_function(function () use (&$made, $tmp, $restoreTasks, $keysDir, $keysDirExisted, $keysBefore) {
    $del = function (string $sql, array $ids) {
        foreach ($ids as $id) {
            try { db()->prepare($sql)->execute([$id]); } catch (Throwable $e) { /* table absent in this schema */ }
        }
    };
    $del('DELETE FROM firewall_commands WHERE id = ?', $made['commands']);
    $del('DELETE FROM emergency_block_targets WHERE block_id = ?', $made['blocks']);
    $del('DELETE FROM emergency_blocks WHERE id = ?', $made['blocks']);
    $del('DELETE FROM update_campaign_targets WHERE campaign_id = ?', $made['campaigns']);
    $del('DELETE FROM update_campaigns WHERE id = ?', $made['campaigns']);
    $del('DELETE FROM reports WHERE id = ?', $made['reports']);
    $del('DELETE FROM report_jobs WHERE id = ?', $made['jobs']);
    foreach (['firewall_commands', 'backups', 'system_logs', 'vpn_config_cache', 'vpn_diagnostic_runs', 'vpn_tunnel_activity', 'exposure_assessments',
              'firewall_system_stats', 'firewall_latency', 'ai_scan_reports', 'config_drift', 'ssh_access_sessions', 'policy_compliance'] as $t) {
        $del("DELETE FROM {$t} WHERE firewall_id = ?", $made['firewalls']);
    }
    $del('DELETE FROM firewalls WHERE id = ?', $made['firewalls']);
    $del('DELETE FROM customers WHERE id = ?', $made['customers']);
    // tunnel_health_monitor writes a firewall's key under the installation's keys/ when none is on disk.
    foreach (glob("{$keysDir}/id_firewall_*") ?: [] as $f) {
        if (!in_array($f, $keysBefore, true)) {
            @unlink($f);
        }
    }
    if (!$keysDirExisted) {
        @rmdir($keysDir);
    }
    $restoreTasks();
    job_rmtree($tmp);
});

function cj_fw(string $name, string $status = 'online', string $checkin = 'NOW()', array $extra = []): int
{
    global $made, $tag;
    $cols = $extra + ['hostname' => "{$tag}_{$name}.example.com", 'ip_address' => '192.0.2.77', 'hardware_id' => md5($name . random_bytes(8)),
             'status' => $status, 'platform_family' => 'opnsense'];
    db()->prepare('INSERT INTO firewalls (' . implode(',', array_keys($cols)) . ", last_checkin, platform_verified_at)
                   VALUES (" . implode(',', array_fill(0, count($cols), '?')) . ", {$checkin}, NOW())")->execute(array_values($cols));
    return $made['firewalls'][] = (int)db()->lastInsertId();
}
/** A command row; $age and $sentAge are SQL intervals ("2 HOUR"). */
function cj_cmd(int $fw, string $status, string $age, string $command = 'echo covcron', ?string $sentAge = null, ?string $completedAge = null): int
{
    global $made;
    db()->prepare("INSERT INTO firewall_commands (firewall_id, command, description, status, created_at, sent_at, completed_at)
                   VALUES (?, ?, 'covcron fixture', ?, NOW() - INTERVAL {$age}, " . ($sentAge ? "NOW() - INTERVAL {$sentAge}" : 'NULL') . ', '
                   . ($completedAge ? "NOW() - INTERVAL {$completedAge}" : 'NULL') . ')')->execute([$fw, $command, $status]);
    return $made['commands'][] = (int)db()->lastInsertId();
}
function cj_cmd_row(int $id): array
{
    $r = db()->query("SELECT status, result FROM firewall_commands WHERE id = {$id}")->fetch(PDO::FETCH_ASSOC);
    return $r ?: ['status' => 'deleted', 'result' => null];
}
function cj_ran_ok(string $job, array $r): bool
{
    return $r['code'] === 0 && (job_task($job)['last_status'] ?? null) === 'ok';
}

// ---------------------------------------------------------------------------------------------------------------
T::group('cron/cleanup_stuck_commands.php: stuck is not the same as waiting');

$live   = cj_fw('live');
$down2d = cj_fw('down2d', 'offline', 'NOW() - INTERVAL 2 DAY');
$down8d = cj_fw('down8d', 'offline', 'NOW() - INTERVAL 8 DAY');
$c = [
    'live_pending'   => cj_cmd($live, 'pending', '2 HOUR'),
    'live_fresh'     => cj_cmd($live, 'pending', '10 MINUTE'),
    'live_sent'      => cj_cmd($live, 'sent', '1 HOUR', 'echo covcron', '1 HOUR'),
    'down2d_pending' => cj_cmd($down2d, 'pending', '2 HOUR', 'sh /tmp/install_opnmanager_agent.sh'),
    'down2d_week'    => cj_cmd($down2d, 'pending', '8 DAY'),
    'down8d_pending' => cj_cmd($down8d, 'pending', '2 HOUR'),
    'orphan'         => 0,
    'done_8d'        => cj_cmd($live, 'completed', '8 DAY', 'echo covcron', '8 DAY', '8 DAY'),
    'done_6d'        => cj_cmd($live, 'completed', '6 DAY', 'echo covcron', '6 DAY', '6 DAY'),
    'failed_15d'     => cj_cmd($live, 'failed', '15 DAY', 'echo covcron', null, '15 DAY'),
    'cancel_13d'     => cj_cmd($live, 'cancelled', '13 DAY', 'echo covcron', null, '13 DAY'),
];
db()->prepare("INSERT INTO firewall_commands (firewall_id, command, description, status) VALUES (2147400001, 'echo covcron', 'covcron fixture', 'pending')")->execute();
$c['orphan'] = $made['commands'][] = (int)db()->lastInsertId();

job_reset_task('cleanup_stuck_commands');
$r = job_run('cron/cleanup_stuck_commands.php');
T::ok(cj_ran_ok('cleanup_stuck_commands', $r), 'the sweep runs and records ok');
$row = cj_cmd_row($c['live_pending']);
T::ok($row['status'] === 'failed' && str_contains((string)$row['result'], 'stuck in pending'), 'a command a live firewall left pending for 2h is failed');
T::eq('pending', cj_cmd_row($c['live_fresh'])['status'], 'a 10 minute old command is left alone');
T::ok(cj_cmd_row($c['live_sent'])['status'] === 'failed' && str_contains((string)cj_cmd_row($c['live_sent'])['result'], 'stuck in sent'), 'a command sent an hour ago without an answer is failed');
T::eq('pending', cj_cmd_row($c['down2d_pending'])['status'], 'regression: a recovery command for a firewall down for 2 days is held, not cancelled');
T::ok(cj_cmd_row($c['down2d_week'])['status'] === 'failed' && str_contains((string)cj_cmd_row($c['down2d_week'])['result'], 'has not returned'), 'a command pending for 8 days is failed (the cap)');
$row = cj_cmd_row($c['down8d_pending']);
T::ok($row['status'] === 'cancelled' && str_contains((string)$row['result'], 'offline for over 7 days'), 'a command for a firewall gone for 8 days is cancelled');
T::ok(cj_cmd_row($c['orphan'])['status'] === 'cancelled' && str_contains((string)cj_cmd_row($c['orphan'])['result'], 'no longer exists'), 'a command for a deleted firewall is cancelled');
T::eq('deleted', cj_cmd_row($c['done_8d'])['status'], 'completed commands older than 7 days are purged');
T::eq('completed', cj_cmd_row($c['done_6d'])['status'], 'younger ones are kept');
T::eq('deleted', cj_cmd_row($c['failed_15d'])['status'], 'failed commands older than 14 days are purged');
T::eq('cancelled', cj_cmd_row($c['cancel_13d'])['status'], 'cancelled commands younger than 14 days are kept');

// ---------------------------------------------------------------------------------------------------------------
T::group('scripts/monitor_agent_health.php');

$quiet = cj_fw('quiet', 'online', 'NOW() - INTERVAL 20 MINUTE');
$reboot = cj_cmd($quiet, 'sent', '40 MINUTE', '/sbin/reboot', '40 MINUTE');
$install = cj_cmd($quiet, 'sent', '40 MINUTE', 'fetch -o /tmp/i.sh https://example.com/install_opnmanager_agent.sh && sh /tmp/i.sh', '40 MINUTE');
$plain = cj_cmd($quiet, 'sent', '40 MINUTE', 'pfctl -s info', '40 MINUTE');
$recent = cj_cmd($quiet, 'sent', '20 MINUTE', 'pfctl -s info', '20 MINUTE');

job_reset_task('monitor_agent_health');
$r = job_run('scripts/monitor_agent_health.php');
T::ok(cj_ran_ok('monitor_agent_health', $r), 'the monitor runs and records ok');
T::ok(str_contains($r['out'], "{$tag}_quiet.example.com: Command {$plain}") && str_contains($r['out'], "{$tag}_quiet.example.com: Command {$recent}"), 'it reports the commands stuck in sent');
T::eq('pending', cj_cmd_row($plain)['status'], 'an ordinary command sent 40 minutes ago is handed back to pending');
T::eq('sent', cj_cmd_row($recent)['status'], 'one sent 20 minutes ago is reported but not reset');
T::eq('sent', cj_cmd_row($reboot)['status'], 'regression: a reboot is not handed back (it would reboot the firewall again)');
T::eq('sent', cj_cmd_row($install)['status'], 'regression: nor an agent install');
T::eq('offline', db()->query("SELECT status FROM firewalls WHERE id = {$quiet}")->fetchColumn(), 'a firewall silent for 20 minutes is marked offline');
T::eq(1, (int)db()->query("SELECT COUNT(*) FROM system_logs WHERE firewall_id = {$quiet} AND level = 'ERROR' AND message LIKE '%hasn''t checked in for%'")->fetchColumn(), 'and that is logged as an error');

// ---------------------------------------------------------------------------------------------------------------
T::group('cron/tunnel_health_monitor.php (ss, curl, ssh, ps, sudo stubbed)');

$stub = job_stub_dir("{$tmp}/bin", [
    // Ports in $dir/listening are reported as listening on 127.0.0.1.
    'ss'      => 'D=$(dirname "$0"); [ -f "$D/listening" ] && sed "s/.*/LISTEN 0 128 127.0.0.1:& 0.0.0.0:*/" "$D/listening"; exit 0',
    // "<port> <code>" lines in $dir/http answer curl; anything else is 000.
    'curl'    => 'D=$(dirname "$0"); for a in "$@"; do case "$a" in *://127.0.0.1:*) P=${a##*:}; P=${P%%/*};; esac; done; '
               . 'C=$(awk -v p="$P" \'$1==p{print $2}\' "$D/http" 2>/dev/null); printf "%s" "${C:-000}"',
    // Hosts in $dir/accepts accept the key; -L to such a host brings its port up.
    'ssh'     => 'D=$(dirname "$0"); H=""; L=""; for a in "$@"; do case "$a" in root@*) H=${a#root@};; 127.0.0.1:*:localhost:*) L=${a#127.0.0.1:}; L=${L%%:*};; esac; done; '
               . 'grep -qx "$H" "$D/accepts" 2>/dev/null || { echo "Permission denied (publickey)."; exit 255; }; '
               . 'case "$*" in *SSH_KEY_VALID*) echo SSH_KEY_VALID;; esac; [ -n "$L" ] && grep -qx "$L" "$D/heals" 2>/dev/null && echo "$L" >> "$D/listening"; exit 0',
    'timeout' => 'shift; exec "$@"',
    'ps'      => 'exit 0',
    'sudo'    => 'exit 0',
]);
$env = ['PATH' => $stub . ':' . getenv('PATH'), 'TMPDIR' => $tmp];
$key = opnmgr_encrypt(base64_encode("-----BEGIN OPENSSH PRIVATE KEY-----\ncovcron-test-key\n-----END OPENSSH PRIVATE KEY-----\n"));
$tw = cj_fw('tunnel', 'online', 'NOW()', ['ssh_private_key' => $key, 'ssh_public_key' => 'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIGNvdmNyb24tdGVzdC1rZXktZm9yLXR1bm5lbHM= covcron']);
$twNoKey = cj_fw('tunnel-nokey');
$twHeal = cj_fw('tunnel-heal', 'online', 'NOW()', ['ssh_private_key' => $key, 'ip_address' => '192.0.2.78']);
$twDown = cj_fw('tunnel-down', 'online', 'NOW()', ['ssh_private_key' => $key, 'ip_address' => '192.0.2.79']);
$base = 64000 + random_int(0, 900);
$sess = function (int $fw, int $port, string $expires) {
    db()->prepare("INSERT INTO ssh_access_sessions (firewall_id, source_ip, tunnel_port, expires_at, last_activity, status)
                   VALUES (?, '203.0.113.5', ?, NOW() + INTERVAL {$expires}, NOW() - INTERVAL 1 HOUR, 'active')")->execute([$fw, $port]);
    return (int)db()->lastInsertId();
};
$sAlive  = $sess($tw, $base, '1 HOUR');
$sNoKey  = $sess($twNoKey, $base + 1, '1 HOUR');
$sReject = $sess($tw, $base + 2, '1 HOUR');
$sHeal   = $sess($twHeal, $base + 3, '1 HOUR');
$sDown   = $sess($twDown, $base + 4, '1 HOUR');
$sOld    = $sess($tw, $base + 5, '-1 MINUTE');
file_put_contents("{$stub}/listening", "{$base}\n");
file_put_contents("{$stub}/http", "{$base} 200\n");
file_put_contents("{$stub}/accepts", "192.0.2.78\n192.0.2.79\n");
file_put_contents("{$stub}/heals", ($base + 3) . "\n");

job_reset_task('tunnel_health_monitor');
$r = job_run('cron/tunnel_health_monitor.php', [], $env);
$act = fn(int $id) => db()->query("SELECT TIMESTAMPDIFF(MINUTE, last_activity, NOW()) FROM ssh_access_sessions WHERE id = {$id}")->fetchColumn();
T::ok(cj_ran_ok('tunnel_health_monitor', $r), 'the monitor runs and records ok');
T::eq(0, (int)$act($sAlive), 'a listening tunnel that answers HTTP has its activity refreshed');
T::eq(1, (int)db()->query("SELECT COUNT(*) FROM system_logs WHERE firewall_id = {$twNoKey} AND level = 'WARNING' AND message LIKE 'Auto-heal skipped for session #{$sNoKey}%'")->fetchColumn(),
    'a dead tunnel whose firewall has no key is skipped with a warning');
$deploys = db()->query("SELECT id, risk_level, is_raw FROM firewall_commands WHERE firewall_id = {$tw} AND action = 'ssh_key_deploy'")->fetchAll(PDO::FETCH_ASSOC);
$made['commands'] = array_merge($made['commands'], array_map('intval', array_column($deploys, 'id')));
T::ok(count($deploys) === 1 && (int)$deploys[0]['is_raw'] === 0, 'a rejected key queues one structured key re-deploy');
T::ok(is_file("{$keysDir}/id_firewall_{$tw}") && substr(sprintf('%o', fileperms("{$keysDir}/id_firewall_{$tw}")), -4) === '0600',
    "the key is written under the installation's keys/ (not /var/www/opnsense), mode 0600");
T::eq(0, (int)$act($sHeal), 'a dead tunnel whose key works is re-established and refreshed');
T::ok(in_array('sudo /usr/bin/php ' . TEST_ROOT . "/scripts/manage_nginx_tunnel_proxy.php create {$sHeal}", job_stub_calls($stub), true), 'and its missing proxy config is recreated');
T::eq(1, (int)db()->query("SELECT COUNT(*) FROM system_logs WHERE firewall_id = {$twDown} AND level = 'ERROR' AND message LIKE 'Auto-heal FAILED for session #{$sDown}%'")->fetchColumn(),
    'a tunnel that does not come back is logged as an error');
T::ok((int)$act($sDown) >= 59, 'and its activity is not refreshed');
$old = db()->query("SELECT status, closed_reason FROM ssh_access_sessions WHERE id = {$sOld}")->fetch(PDO::FETCH_ASSOC);
T::ok($old['status'] === 'closed' && str_contains((string)$old['closed_reason'], 'Expired'), 'an expired session is closed');
T::ok(in_array('sudo /usr/bin/php ' . TEST_ROOT . "/scripts/manage_nginx_tunnel_proxy.php remove {$sOld}", job_stub_calls($stub), true), 'and its proxy config removed');
T::ok(str_contains($r['out'], '1 alive, 1 healed, 1 expired cleaned'), 'the summary counts what happened');

$r = job_run('cron/tunnel_health_monitor.php', [], $env);
T::eq(1, (int)db()->query("SELECT COUNT(*) FROM firewall_commands WHERE firewall_id = {$tw} AND action = 'ssh_key_deploy'")->fetchColumn(), 'a second run does not queue another key re-deploy');

if (!$asRoot) {
    $lockDir = "{$tmp}/nolock";
    mkdir($lockDir, 0500);
    job_reset_task('tunnel_health_monitor');
    $r = job_run('cron/tunnel_health_monitor.php', [], ['TMPDIR' => $lockDir] + $env);
    chmod($lockDir, 0700);
    T::eq(1, $r['code'], 'a lock file that cannot be created fails the run (exit 1)');
    $t = job_task('tunnel_health_monitor');
    T::ok(($t['last_status'] ?? '') === 'failed' && str_contains((string)$t['last_message'], 'lock file'), 'and is recorded as failed with the reason');
}
db()->exec("DELETE FROM ssh_access_sessions WHERE id IN ({$sAlive},{$sNoKey},{$sReject},{$sHeal},{$sDown},{$sOld})");

// ---------------------------------------------------------------------------------------------------------------
T::group('cron/emergency_reconcile.php');

$efw = cj_fw('emergency');
db()->prepare("INSERT INTO emergency_blocks (value, scope_type, scope_ids, reason, status, created_by) VALUES ('198.51.100.66', 'firewall', ?, 'covcron', 'active', 'test')")
    ->execute([json_encode([$efw])]);
$block = $made['blocks'][] = (int)db()->lastInsertId();
$okCmd = cj_cmd($efw, 'completed', '5 MINUTE', 'echo block');
db()->prepare('UPDATE firewall_commands SET result = ? WHERE id = ?')->execute(["added\nOPNMGR_EMERGENCY=ok\n", $okCmd]);
$badCmd = cj_cmd(cj_fw('emergency-b'), 'failed', '5 MINUTE', 'echo block');
$pendCmd = cj_cmd(cj_fw('emergency-c'), 'pending', '1 MINUTE', 'echo block');
$target = function (int $cmdId) use ($block) {   // one target per firewall and block
    $fwId = (int)db()->query("SELECT firewall_id FROM firewall_commands WHERE id = {$cmdId}")->fetchColumn();
    db()->prepare("INSERT INTO emergency_block_targets (block_id, firewall_id, status, command_id) VALUES (?, ?, 'queued', ?)")->execute([$block, $fwId, $cmdId]);
    return (int)db()->lastInsertId();
};
$tOk = $target($okCmd);
$tBad = $target($badCmd);
$tWait = $target($pendCmd);

job_reset_task('emergency_reconcile');
$r = job_run('cron/emergency_reconcile.php');
$st = fn(int $id) => db()->query("SELECT status, detail FROM emergency_block_targets WHERE id = {$id}")->fetch(PDO::FETCH_ASSOC);
T::ok(cj_ran_ok('emergency_reconcile', $r), 'the reconciler runs and records ok');
T::eq('enforced', $st($tOk)['status'], 'a firewall that confirmed the block is marked enforced');
T::ok($st($tBad)['status'] === 'failed' && str_contains((string)$st($tBad)['detail'], 'without confirming'), 'a command that failed without confirming marks the target failed');
T::eq('queued', $st($tWait)['status'], 'a command not yet answered stays queued');
T::ok(preg_match('/enforced [1-9]\d*, failed [1-9]/', (string)(job_task('emergency_reconcile')['last_message'] ?? '')) === 1, 'the counts are recorded with the run');

// ---------------------------------------------------------------------------------------------------------------
T::group('cron/vpn_topology_refresh.php');

$vfw = cj_fw('vpn');
$vNone = cj_fw('vpn-none');
$store = "{$tmp}/vpnstore";
mkdir($store, 0700);
copy(TEST_ROOT . '/tests/fixtures/configs/opnsense-26.7-home-sanitized.xml', "{$store}/home.xml");
db()->prepare("INSERT INTO backups (firewall_id, backup_file, backup_type, file_size, storage_path, validated, uploaded_at) VALUES (?, 'home.xml', 'automated', ?, ?, 1, NOW())")
    ->execute([$vfw, filesize("{$store}/home.xml"), "{$store}/home.xml"]);
db()->prepare("INSERT INTO vpn_diagnostic_runs (run_group, firewall_id, method, target, status, created_at) VALUES (?, ?, 'ping', '192.0.2.1', 'completed', NOW() - INTERVAL 100 DAY)")
    ->execute([md5($tag), $vfw]);
$oldRun = (int)db()->lastInsertId();

job_reset_task('vpn_topology_refresh');
$r = job_run('cron/vpn_topology_refresh.php');
T::ok(cj_ran_ok('vpn_topology_refresh', $r), 'the refresh runs and records ok');
T::eq(1, (int)db()->query("SELECT COUNT(*) FROM vpn_config_cache WHERE firewall_id = {$vfw}")->fetchColumn(), 'a firewall with a stored configuration has its VPN slice parsed and cached');
T::eq(0, (int)db()->query("SELECT COUNT(*) FROM vpn_config_cache WHERE firewall_id = {$vNone}")->fetchColumn(), 'a firewall with no backup gets no slice');
T::eq(0, (int)db()->query("SELECT COUNT(*) FROM vpn_diagnostic_runs WHERE id = {$oldRun}")->fetchColumn(), 'diagnostic runs older than 90 days are pruned');
T::ok(preg_match('/parsed=[1-9]\d* .*no_config=[1-9]/', $r['out']) === 1, 'the summary counts parsed and unconfigured firewalls');
$r = job_run('cron/vpn_topology_refresh.php');
T::ok(preg_match('/cached=[1-9]/', $r['out']) === 1, 'a second run reuses the cache for an unchanged backup');

// ---------------------------------------------------------------------------------------------------------------
T::group('cron/prune_telemetry.php');

$tfw = cj_fw('telemetry');
foreach ([400, 10] as $days) {
    db()->prepare("INSERT INTO firewall_system_stats (firewall_id, recorded_at, cpu_percent) VALUES (?, NOW() - INTERVAL {$days} DAY, 5)")->execute([$tfw]);
    db()->prepare("INSERT INTO firewall_latency (firewall_id, latency_ms, measured_at) VALUES (?, 3, NOW() - INTERVAL {$days} DAY)")->execute([$tfw]);
}
$count = fn(string $t, string $col) => (int)db()->query("SELECT COUNT(*) FROM {$t} WHERE firewall_id = {$tfw}")->fetchColumn();
job_reset_task('prune_telemetry');
$r = job_run('cron/prune_telemetry.php', ['--days=365', '--log-days=3650']);
T::ok(cj_ran_ok('prune_telemetry', $r) && str_contains($r['out'], 'Report only'), 'without --apply it reports');
T::eq(2, $count('firewall_system_stats', 'recorded_at'), 'and deletes nothing');
T::ok(preg_match('/firewall_system_stats\s+\d+ rows, [1-9]\d* older than 365 days \(would delete\)/', $r['out']) === 1, 'it counts what would go');
$r = job_run('cron/prune_telemetry.php', ['--apply', '--days=365', '--log-days=3650']);
T::eq(0, $r['code'], '--apply exits 0');
T::eq(1, $count('firewall_system_stats', 'recorded_at'), 'stats older than the window are deleted, newer kept');
T::eq(1, $count('firewall_latency', 'measured_at'), 'latency likewise');
job_reset_task('prune_telemetry');
$r = job_run('cron/prune_telemetry.php', ['--apply', '--days=0', '--log-days=3650']);
T::ok($r['code'] === 2 && (job_task('prune_telemetry')['last_status'] ?? null) === 'failed',
    '--days=0 --apply is refused and recorded as a failed run (regression: it deleted every telemetry row)');
T::eq(1, $count('firewall_system_stats', 'recorded_at'), 'and the 10-day-old row is still there');

// ---------------------------------------------------------------------------------------------------------------
T::group('cron/cleanup_old_reports.php');

$afw = cj_fw('ai');
foreach ([40, 10] as $days) {
    db()->prepare("INSERT INTO ai_scan_reports (firewall_id, provider, summary, created_at) VALUES (?, 'test', 'covcron', NOW() - INTERVAL {$days} DAY)")->execute([$afw]);
}
job_reset_task('cleanup_old_reports');
$r = job_run('cron/cleanup_old_reports.php');
T::ok(cj_ran_ok('cleanup_old_reports', $r), 'the cleanup runs and records ok');
T::eq(['10'], array_map('strval', db()->query("SELECT DATEDIFF(NOW(), created_at) FROM ai_scan_reports WHERE firewall_id = {$afw}")->fetchAll(PDO::FETCH_COLUMN)),
    'AI reports older than 30 days are deleted, newer kept');
T::ok((int)db()->query("SELECT COUNT(*) FROM system_logs WHERE category = 'HOUSEKEEPING' AND message LIKE 'Deleted % AI scan reports older than 30 days%' AND timestamp > NOW() - INTERVAL 10 MINUTE")->fetchColumn() >= 1,
    'and the deletion is logged');

// ---------------------------------------------------------------------------------------------------------------
T::group('cron/report_run.php and cron/report_prune.php');

db()->prepare("INSERT INTO report_jobs (dedupe_key, dedupe_source, report_type, scope_id, params, status, max_attempts)
               VALUES (NULL, ?, 'firewall', 2147400002, '{\"period\":\"bogus\"}', 'queued', 1)")->execute([hash('sha256', $tag)]);
$badJob = $made['jobs'][] = (int)db()->lastInsertId();
job_reset_task('report_run');
$r = job_run('cron/report_run.php');
$job = db()->query("SELECT status, last_error FROM report_jobs WHERE id = {$badJob}")->fetch(PDO::FETCH_ASSOC);
T::ok($job['status'] === 'failed' && (string)$job['last_error'] !== '', 'a report job that cannot be built fails with its reason');
$t = job_task('report_run');
T::ok(($t['last_status'] ?? '') === 'failed' && str_contains((string)$t['last_message'], 'failed=1'), 'and the run is recorded as failed, not ok');
T::ok(str_contains($r['out'], 'jobs processed='), 'a run with failures prints its summary even without --verbose');

$rep = function (int $days) use ($tag) {
    global $made;
    db()->prepare("INSERT INTO reports (report_type, title, timezone, period_start, period_end, sections, generated_at, html_path, html_sha256, snapshot_json, snapshot_sha256)
                   VALUES ('fleet', ?, 'UTC', 0, 1, '[]', NOW() - INTERVAL {$days} DAY, ?, ?, '{}', ?)")
        ->execute(["{$tag} report", "{$tag}/missing.html", str_repeat('0', 64), str_repeat('0', 64)]);
    return $made['reports'][] = (int)db()->lastInsertId();
};
$oldRep = $rep(800);
$newRep = $rep(5);
$exists = fn(int $id) => (int)db()->query("SELECT COUNT(*) FROM reports WHERE id = {$id}")->fetchColumn();
job_reset_task('report_prune');
$r = job_run('cron/report_prune.php', ['--days=400']);
T::ok(cj_ran_ok('report_prune', $r) && preg_match('/Retention 400 days: [1-9]\d* report\(s\) past retention, 0 deleted \(report only\)/', $r['out']) === 1, 'report only by default');
T::eq(1, $exists($oldRep), 'and nothing is deleted');
$r = job_run('cron/report_prune.php', ['--apply', '--days=400']);
T::ok($r['code'] === 0 && $exists($oldRep) === 0 && $exists($newRep) === 1, '--apply deletes reports past retention and keeps newer ones');
$r = job_run('cron/report_prune.php', ['--days=1']);
T::ok(str_contains($r['out'], 'Retention 30 days'), 'retention is never shorter than 30 days, whatever is asked');

// ---------------------------------------------------------------------------------------------------------------
T::group('Policy, exposure and fleet update jobs');

foreach (['policy_compliance', 'policy_reconcile'] as $job) {
    job_reset_task($job);
    $r = job_run("cron/{$job}.php");
    $line = trim((string)preg_replace('/^\S+ /', '', trim($r['out'])));
    T::ok(cj_ran_ok($job, $r) && $line !== '' && (job_task($job)['last_message'] ?? '') === $line, "{$job}: records ok with the summary it printed");
}
$xfw = cj_fw('exposure');
// 3.144.0: automatic assessment is off unless turned on; the job then records ok that it skipped.
$xAuto = db()->query("SELECT value FROM settings WHERE name = 'exposure_auto_assess'")->fetchColumn();
db()->exec("DELETE FROM settings WHERE name = 'exposure_auto_assess'");
job_reset_task('exposure_assess');
$r = job_run('cron/exposure_assess.php');
T::ok(cj_ran_ok('exposure_assess', $r) && str_contains((string)job_task('exposure_assess')['last_message'], 'skipped: automatic assessment is off')
      && (int)db()->query("SELECT COUNT(*) FROM exposure_assessments WHERE firewall_id = {$xfw}")->fetchColumn() === 0, 'exposure_assess while automatic assessment is off: assesses nothing, records ok');
db()->exec("INSERT INTO settings (name, value) VALUES ('exposure_auto_assess', '1')");
job_reset_task('exposure_assess');
$r = job_run('cron/exposure_assess.php');
T::ok(cj_ran_ok('exposure_assess', $r) && preg_match('/assessed [1-9]\d*, failed 0/', (string)job_task('exposure_assess')['last_message']) === 1, 'exposure_assess, when on, assesses every firewall and records ok');
T::eq(1, (int)db()->query("SELECT COUNT(*) FROM exposure_assessments WHERE firewall_id = {$xfw}")->fetchColumn(), 'and stores an assessment for this firewall');
db()->exec("DELETE FROM settings WHERE name = 'exposure_auto_assess'");
if ($xAuto !== false) { db()->prepare("INSERT INTO settings (name, value) VALUES ('exposure_auto_assess', ?)")->execute([$xAuto]); }

db()->prepare("INSERT INTO update_campaigns (name, status, current_ring, started_at) VALUES (?, 'running', 'pilot', NOW())")->execute(["{$tag} campaign"]);
$camp = $made['campaigns'][] = (int)db()->lastInsertId();
job_reset_task('fleet_update_dispatch');
$r = job_run('cron/fleet_update_dispatch.php');
T::ok(cj_ran_ok('fleet_update_dispatch', $r) && str_contains((string)job_task('fleet_update_dispatch')['last_message'], "#{$camp} "), 'fleet_update_dispatch ticks each running campaign and records it');
T::eq('completed', db()->query("SELECT status FROM update_campaigns WHERE id = {$camp}")->fetchColumn(), 'a running campaign with nothing left to do is completed');

// ---------------------------------------------------------------------------------------------------------------
T::group('inc/cron_runs.php: an outcome a job records itself is kept');

// exposure_assess, connect_sync and connect_process_inbound report a partial failure with cron_run_finish(false, ...).
// cron_run_begin()'s shutdown handler then wrote ok over it, and the summary with it. A job file that does exactly that:
$driver = "{$tmp}/job_partial_failure.php";
file_put_contents($driver, "<?php\nrequire " . var_export(TEST_ROOT . '/inc/bootstrap_agent.php', true) . ";\nrequire " . var_export(TEST_ROOT . '/inc/cron_runs.php', true) . ";\n"
    . "cron_run_begin('exposure_assess');\ncron_run_finish('exposure_assess', \$argv[1] === 'ok', 'assessed 3, failed ' . (\$argv[1] === 'ok' ? 0 : 1));\n"
    . "if ((\$argv[2] ?? '') === 'exit') { cron_run_exit(4); }\n");
job_reset_task('exposure_assess');
job_run($driver, ['failed']);
$t = job_task('exposure_assess');
T::ok(($t['last_status'] ?? '') === 'failed' && ($t['last_message'] ?? '') === 'assessed 3, failed 1', 'regression: a failure the job recorded stays failed, with its summary');
T::ok((int)db()->query("SELECT last_duration_ms IS NOT NULL FROM scheduled_tasks WHERE task_name = 'exposure_assess'")->fetchColumn() === 1, 'and the duration is still recorded');
job_run($driver, ['ok']);
T::ok((job_task('exposure_assess')['last_status'] ?? '') === 'ok' && (job_task('exposure_assess')['last_message'] ?? '') === 'assessed 3, failed 0', 'an ok it recorded stays ok, with its summary');
job_run($driver, ['ok', 'exit']);
$t = job_task('exposure_assess');
T::ok(($t['last_status'] ?? '') === 'failed' && ($t['last_message'] ?? '') === 'assessed 3, failed 0', 'a non-zero exit after it still fails the run, keeping the summary');

// ---------------------------------------------------------------------------------------------------------------
T::group('Maintenance scripts');

$r = job_run('scripts/check_referential_integrity.php', ['--json', '--all']);
$j = json_decode($r['out'], true) ?: [];
$fc = array_values(array_filter($j['orphans'] ?? [], fn($f) => $f['table'] === 'firewall_commands'));
T::ok(isset($fc[0]) && str_contains((string)$fc[0]['firewall_ids'], '2147400001') && $fc[0]['rule'] === '(no FK)', '--all finds a command left for a deleted firewall');
T::eq(1, $r['code'], 'orphans fail the check (exit 1)');
db()->prepare("INSERT INTO audit_log (action, firewall_id, message) VALUES ('covcron.test', 2147400003, ?)")->execute([$tag]);
$auditId = (int)db()->lastInsertId();
$r = job_run('scripts/check_referential_integrity.php', ['--json', '--all']);
$j = json_decode($r['out'], true) ?: [];
$al = array_values(array_filter($j['orphans'] ?? [], fn($f) => $f['table'] === 'audit_log'));
T::ok(isset($al[0]) && str_contains((string)$al[0]['note'], 'history'), 'audit history of a deleted firewall is reported as expected, not a defect');
db()->exec("DELETE FROM audit_log WHERE id = {$auditId}");
db()->exec("DELETE FROM firewall_commands WHERE id = {$c['orphan']}");
$r = job_run('scripts/check_referential_integrity.php');
T::ok(str_contains($r['out'], 'table(s) referencing firewalls'), 'the text report states what it checked');

$in = "{$tmp}/in.xml";
$out = "{$tmp}/out.xml";
file_put_contents($in, '<?xml version="1.0"?>' . "\n<opnsense><system><hostname>gw</hostname><domain>corp-secret.example.org</domain>"
    . "<user><name>root</name><password>\$2y\$10\$realhashrealhashrealhash</password><email>admin@corp-secret.example.org</email></user></system>"
    . "<interfaces><wan><ipaddr>8.20.30.40</ipaddr><descr>Acme head office uplink</descr></wan><lan><ipaddr>192.168.1.1</ipaddr></lan></interfaces>"
    . "<ipsec><phase1><pre-shared-key>hunter2</pre-shared-key><remote-gateway>8.20.30.41</remote-gateway></phase1></ipsec></opnsense>\n");
$r = job_run('scripts/sanitize_config_fixture.php', [$in, $out]);
$s = (string)@file_get_contents($out);
T::ok($r['code'] === 0 && $s !== '', 'sanitize_config_fixture writes the output');
T::ok(!str_contains($s, 'realhash') && !str_contains($s, 'hunter2'), 'password hashes and pre-shared keys are removed');
T::ok(!str_contains($s, '8.20.30.40') && !str_contains($s, '8.20.30.41') && str_contains($s, '203.0.113.'), 'public addresses become documentation addresses');
T::ok(!str_contains($s, 'corp-secret') && !str_contains($s, 'Acme head office'), 'domains, e-mail addresses and descriptions are replaced');
T::ok(str_contains($s, '192.168.1.1') && simplexml_load_string($s) !== false, 'private addresses are kept and the result is still XML');
T::eq(2, job_run('scripts/sanitize_config_fixture.php')['code'], 'missing arguments are a usage error (exit 2)');

$r = job_run('scripts/schema_baseline.php', ['firewalls']);
T::ok($r['code'] === 0 && preg_match('/INSERT IGNORE INTO `settings`/', $r['out']) === 1, 'schema_baseline emits the migration seed rows');
T::ok(str_contains($r['out'], 'schema_migrations') && !preg_match('/INSERT IGNORE INTO `firewalls`/', $r['out']), 'with the migration baseline, and without tables it was told to skip');

$r = job_run('scripts/check_versions.php');
T::ok($r['code'] === 0, 'check_versions finds VERSION, inc/version.php and the derived references in agreement' . ($r['code'] === 0 ? '' : ': ' . trim($r['out'])));

exit(T::summary());
