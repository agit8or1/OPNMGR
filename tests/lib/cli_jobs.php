<?php
/**
 * Helpers for suites that run cron jobs and maintenance scripts as real processes
 * (tests/backup_jobs_test.php, tests/cron_jobs_test.php).
 *
 * A job runs as `php <script> [args]`, never `php -r`, so the coverage runner's prepend measures it. External programs
 * the job shells out to (ssh, curl, ss, ps, sudo, ...) are replaced by stubs in a directory put first on PATH: each
 * stub appends its name and arguments to a log and does what the suite told it to. Nothing real is contacted.
 */

/**
 * Run a script (relative to the project root, or absolute) as its own PHP process with the suite's environment plus $env.
 *
 * @return array{code:int, out:string, err:string}
 */
function job_run(string $script, array $args = [], array $env = []): array
{
    $base = getenv();
    $base['DB_NAME'] = (string)getenv('DB_NAME');
    $full = array_merge($base, $env);
    $path = str_starts_with($script, '/') ? $script : TEST_ROOT . '/' . $script;   // absolute: a scratch driver
    $proc = proc_open(array_merge([PHP_BINARY, $path], $args),
        [0 => ['pipe', 'r'], 1 => ['pipe', 'w'], 2 => ['pipe', 'w']], $pipes, TEST_ROOT, $full);
    if (!is_resource($proc)) {
        return ['code' => -1, 'out' => '', 'err' => 'could not start ' . $script];
    }
    fclose($pipes[0]);
    $out = (string)stream_get_contents($pipes[1]);
    $err = (string)stream_get_contents($pipes[2]);
    fclose($pipes[1]);
    fclose($pipes[2]);
    $code = proc_close($proc);
    if (getenv('TEST_VERBOSE')) {
        echo "    [{$script} exit {$code}]\n" . preg_replace('/^/m', '    | ', trim($out . "\n" . $err)) . "\n";
    }
    return ['code' => $code, 'out' => $out, 'err' => $err];
}

/**
 * A directory of stub programs. $stubs maps a program name to the body of a sh script; every stub first logs
 * "<name> <args>" to $dir/calls.log. Returns the directory; prepend it to PATH.
 */
function job_stub_dir(string $dir, array $stubs): string
{
    if (!is_dir($dir)) {
        mkdir($dir, 0700, true);
    }
    foreach ($stubs as $name => $body) {
        file_put_contents("{$dir}/{$name}", "#!/bin/sh\necho \"{$name} \$*\" >> " . escapeshellarg("{$dir}/calls.log") . "\n{$body}\n");
        chmod("{$dir}/{$name}", 0755);
    }
    return $dir;
}

/** What the stubs in $dir were called with, one line per call. */
function job_stub_calls(string $dir): array
{
    $f = "{$dir}/calls.log";
    return is_file($f) ? array_values(array_filter(explode("\n", (string)file_get_contents($f)))) : [];
}

/** Recursively remove a scratch directory (restoring permissions a test removed). */
function job_rmtree(string $dir): void
{
    if ($dir === '' || !is_dir($dir) || !str_starts_with($dir, sys_get_temp_dir())) {
        return;
    }
    exec('chmod -R u+rwx ' . escapeshellarg($dir) . ' 2>/dev/null; rm -rf ' . escapeshellarg($dir));
}

/**
 * Save the scheduled_tasks rows of $jobs; the returned closure puts them back. Running a job overwrites its row,
 * which other suites (and the scheduled jobs page) read.
 */
function job_save_task_rows(array $jobs): callable
{
    $in = implode(',', array_fill(0, count($jobs), '?'));
    $s = db()->prepare("SELECT task_name, last_status, last_run, last_message, last_duration_ms FROM scheduled_tasks WHERE task_name IN ({$in})");
    $s->execute($jobs);
    $saved = $s->fetchAll(PDO::FETCH_ASSOC);
    return function () use ($saved) {
        foreach ($saved as $r) {
            db()->prepare('UPDATE scheduled_tasks SET last_status = ?, last_run = ?, last_message = ?, last_duration_ms = ? WHERE task_name = ?')
                ->execute([$r['last_status'], $r['last_run'], $r['last_message'], $r['last_duration_ms'], $r['task_name']]);
        }
    };
}

/** Clear a job's recorded outcome so the next assertion sees only the run that follows. */
function job_reset_task(string $job): void
{
    db()->prepare('UPDATE scheduled_tasks SET last_status = NULL, last_run = NULL, last_message = NULL WHERE task_name = ?')->execute([$job]);
}

/** @return array{last_status:?string, last_message:?string, last_run:?string}|null */
function job_task(string $job): ?array
{
    $s = db()->prepare('SELECT last_status, last_message, last_run FROM scheduled_tasks WHERE task_name = ?');
    $s->execute([$job]);
    $r = $s->fetch(PDO::FETCH_ASSOC);
    return $r ?: null;
}

/** A signed-in session for call_endpoint(), as tests/scope_pages_test.php builds it. */
function job_session(int $userId, string $role, string $csrf): array
{
    return ['user_id' => $userId, 'username' => 'u' . $userId, 'role' => $role, 'session_version' => 0, 'twofa_verified' => true,
            'login_time' => time(), 'last_activity' => time(), 'last_regenerated' => time(), 'csrf_token' => $csrf];
}
