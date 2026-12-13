<?php
/**
 * Job outcomes are reported honestly (3.100.1).
 *
 * From 2026-11-06 (3.79.0) to 2026-12-13 no configuration backup succeeded on any firewall: the nightly jobs queue
 * the structured action `backup_upload`, which the platform gate did not map to a capability, so every command was
 * refused, and the jobs ended with exit(1), which the scheduler recorded as "ok" because its shutdown hook only saw
 * PHP fatals. This suite pins both halves:
 *   1. every action that code queues to a firewall maps to a platform capability (a static scan of the source);
 *   2. a job that ends with cron_run_exit(non-zero) is recorded as failed with its message; exit 0 stays ok; and no
 *      job that records its run ends with a bare non-zero exit() after cron_run_begin().
 *
 *   DB_NAME=opnsense_fw_test php tests/job_outcome_test.php
 */

require_once __DIR__ . '/bootstrap.php';
require_once TEST_ROOT . '/inc/bootstrap_agent.php';
require_once TEST_ROOT . '/inc/platform/platform.php';
require_once TEST_ROOT . '/inc/agent_commands.php';

if (strpos((string)db()->query('SELECT DATABASE()')->fetchColumn(), 'opnsense_fw_test') !== 0) {
    fwrite(STDERR, "Refusing: not connected to a test database\n");
    exit(2);
}

/** PHP files of the product (not tests, vendor or node_modules). */
function jo_sources(): array {
    $out = [];
    $it = new RecursiveIteratorIterator(new RecursiveDirectoryIterator(TEST_ROOT, FilesystemIterator::SKIP_DOTS));
    foreach ($it as $f) {
        $rel = substr($f->getPathname(), strlen(TEST_ROOT) + 1);
        if (!str_ends_with($rel, '.php') || preg_match('#^(tests|vendor|node_modules|\.git)/#', $rel)) { continue; }
        $out[$rel] = (string)file_get_contents($f->getPathname());
    }
    return $out;
}
$src = jo_sources();

// ---------------------------------------------------------------------------------------------------------------------
T::group('Every queued firewall action maps to a platform capability');
$queued = [];
foreach ($src as $rel => $code) {
    $off = 0;
    while (($i = strpos($code, 'queue_firewall_command(', $off)) !== false) {
        $off = $i + 1;
        $depth = 0;   // only the call's own arguments: up to the matching closing parenthesis
        for ($j = $i + strlen('queue_firewall_command'); $j < strlen($code); $j++) {
            if ($code[$j] === '(') { $depth++; } elseif ($code[$j] === ')' && --$depth === 0) { break; }
        }
        if (preg_match_all("/'action'\s*=>\s*'([a-z_]+)'/", substr($code, $i, $j - $i), $m)) {
            foreach ($m[1] as $a) { $queued[$a][] = $rel; }
        }
    }
}
foreach (array_keys(agent_command_catalog()) as $a) { $queued[$a][] = 'agent_command_catalog'; }
T::ok(isset($queued['backup_upload'], $queued['retrieve_config'], $queued['policy_apply']), 'the scan finds the queued actions (' . count($queued) . ')');
$unmapped = array_keys(array_filter($queued, fn($files, $a) => platform_action_capability($a) === null, ARRAY_FILTER_USE_BOTH));
T::eq([], $unmapped, 'no queued action is unmapped (an unmapped action is never delivered)');
T::eq('config.backup', platform_action_capability('backup_upload'), 'the nightly backup action needs config.backup, like a manual backup');
$opn = ['id' => 0, 'platform_family' => 'opnsense', 'platform_verified_at' => date('Y-m-d H:i:s'), 'platform_os_version' => '26.7.8',
        'platform_detection_confidence' => 'high', 'platform_probe' => '{}', 'platform_edition' => null];
$v = platform_delivery_verdict($opn, ['action' => 'backup_upload', 'is_raw' => 0, 'command' => 'true']);
T::ok($v['deliver'], 'a backup_upload command is delivered to a verified OPNsense firewall: ' . $v['reason']);

// ---------------------------------------------------------------------------------------------------------------------
T::group('A failed job is recorded as failed');
$job = '__jo_' . bin2hex(random_bytes(3));
db()->prepare("INSERT INTO scheduled_tasks (task_name, description, schedule, script_path, expected_interval_minutes, enabled) VALUES (?, 'test', 'Daily at 01:00', 'x.php', 1440, 1)")->execute([$job]);
register_shutdown_function(fn() => db()->prepare('DELETE FROM scheduled_tasks WHERE task_name = ?')->execute([$job]));
$run = function (string $body) use ($job): array {
    $code = 'require ' . var_export(TEST_ROOT . '/inc/bootstrap_agent.php', true) . '; require_once ' . var_export(TEST_ROOT . '/inc/cron_runs.php', true) . ';'
          . ' cron_run_begin(' . var_export($job, true) . '); ' . $body;
    exec('DB_NAME=' . escapeshellarg((string)getenv('DB_NAME')) . ' ' . escapeshellarg(PHP_BINARY) . ' -d display_errors=0 -r ' . escapeshellarg($code) . ' 2>/dev/null', $o, $rc);
    $row = db()->prepare('SELECT last_status, last_message FROM scheduled_tasks WHERE task_name = ?');
    $row->execute([$job]);
    return ['rc' => $rc] + $row->fetch(PDO::FETCH_ASSOC);
};
$r = $run('cron_run_exit(1, "0 successful, 2 failed");');
T::ok($r['rc'] === 1 && $r['last_status'] === 'failed' && $r['last_message'] === '0 successful, 2 failed', 'cron_run_exit(1, message): exit code 1, recorded failed with the message');
$r = $run('cron_run_exit(3);');
T::ok($r['last_status'] === 'failed' && $r['last_message'] === 'exited with code 3', 'without a message the exit code is recorded');
$r = $run('cron_run_exit(0);');
T::ok($r['rc'] === 0 && $r['last_status'] === 'ok' && $r['last_message'] === null, 'cron_run_exit(0) is ok');
$r = $run('echo "done";');
T::ok($r['last_status'] === 'ok', 'a job that just finishes is ok');
$r = $run('undefined_function_jo();');
T::ok($r['last_status'] === 'failed' && str_contains((string)$r['last_message'], 'undefined_function_jo'), 'a fatal is still recorded as failed');

// ---------------------------------------------------------------------------------------------------------------------
T::group('No recorded job hides a failure behind a bare exit');
$bare = [];
foreach ($src as $rel => $code) {
    $i = strpos($code, 'cron_run_begin(');
    if ($i === false || $rel === 'inc/cron_runs.php') { continue; }
    if (preg_match_all('/(?<![a-z_])exit\s*\(\s*([^)]*)\)/', substr($code, $i), $m)) {
        foreach ($m[1] as $arg) {
            if (trim($arg) !== '' && trim($arg) !== '0') { $bare[] = "{$rel}: exit({$arg})"; }
        }
    }
}
T::eq([], $bare, 'after cron_run_begin(), non-zero exits go through cron_run_exit()');

exit(T::summary());
