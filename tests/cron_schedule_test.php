<?php
/**
 * deploy/opnmanager.cron schedules exactly the registered jobs, as registered.
 *
 * Run with: tests/lib/make_test_db.sh && DB_NAME=opnsense_fw_test php tests/cron_schedule_test.php
 *
 * Until 3.82.0 the repository shipped no crontab. Jobs were scheduled by hand
 * from comments in their headers, and several module jobs never were.
 */

require_once __DIR__ . '/bootstrap.php';
require_once TEST_ROOT . '/inc/bootstrap_agent.php';

$lines = [];
foreach (file(TEST_ROOT . '/deploy/opnmanager.cron') ?: [] as $l) {
    if (preg_match('#^(\S+ \S+ \S+ \S+ \S+)\s+(\S+)\s+php /var/www/opnsense/(\S+)#', trim($l), $m)) {
        $lines[$m[3]] = ['cron' => $m[1], 'user' => $m[2]];
    }
}
$tasks = db()->query('SELECT task_name, script_path, schedule FROM scheduled_tasks')->fetchAll(PDO::FETCH_ASSOC);
T::ok(count($tasks) >= 20, 'the registry lists the jobs');

/** Expected cron spec from the registry's schedule text, or null if it cannot say. */
function expected(string $schedule): ?string {
    if ($schedule === 'Every minute') return '*/1 * * * *';
    if (preg_match('/^Every (\d+) minutes$/', $schedule, $m)) return "*/{$m[1]} * * * *";
    if (preg_match('/^Hourly at :(\d{2})$/', $schedule, $m)) return (int)$m[1] . ' * * * *';
    if (preg_match('/^Every (\d+) hours at :(\d{2})$/', $schedule, $m)) return (int)$m[2] . " */{$m[1]} * * *";
    if (preg_match('/^Daily at (\d{2}):(\d{2})$/', $schedule, $m)) return (int)$m[2] . ' ' . (int)$m[1] . ' * * *';
    return null;
}

foreach ($tasks as $t) {
    $path = $t['script_path'];
    T::ok(is_file(TEST_ROOT . '/' . $path), "{$t['task_name']}: {$path} exists");
    T::ok(isset($lines[$path]), "{$t['task_name']} is scheduled in deploy/opnmanager.cron");
    if (!isset($lines[$path])) continue;
    T::eq('www-data', $lines[$path]['user'], "{$t['task_name']} runs as www-data");
    $want = expected($t['schedule']);
    if ($want !== null) {
        T::eq($want, $lines[$path]['cron'], "{$t['task_name']} runs on its registered schedule ({$t['schedule']})");
    } else {
        T::ok($t['schedule'] === 'Hourly' && preg_match('/^\d{1,2} \* \* \* \*$/', $lines[$path]['cron']) === 1,
            "{$t['task_name']} schedule '{$t['schedule']}' matches " . $lines[$path]['cron']);
    }
}
$registered = array_column($tasks, 'script_path');
foreach (array_keys($lines) as $path) {
    T::ok(in_array($path, $registered, true), "{$path} in the cron file is registered in scheduled_tasks");
}
T::ok(!file_exists(TEST_ROOT . '/cron/cleanup_ai_reports.php'), 'the unscheduled duplicate of cleanup_old_reports.php is gone');

exit(T::summary());
