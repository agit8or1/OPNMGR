<?php
/**
 * System Update - Server-Sent Events stream for real-time progress
 */
require_once __DIR__ . '/../inc/bootstrap.php';

requireLogin();
requireAdmin();
require_once __DIR__ . '/../inc/env.php';
// Validate CSRF token
$token = $_GET['csrf_token'] ?? '';
if (!csrf_verify($token)) {
    header('Content-Type: text/event-stream');
    echo "data: " . json_encode(['step' => 'error', 'message' => 'Invalid CSRF token']) . "\n\n";
    exit;
}

header('Content-Type: text/event-stream');
header('Cache-Control: no-cache');
header('Connection: keep-alive');
header('X-Accel-Buffering: no');

// Disable output buffering
while (ob_get_level()) ob_end_clean();
set_time_limit(120);

require_once __DIR__ . '/../inc/system_update.php';
require_once __DIR__ . '/../inc/system_backup.php';

function sendEvent($step, $message, $status = 'running') {
    echo "data: " . json_encode(['step' => $step, 'message' => $message, 'status' => $status]) . "\n\n";
    flush();
}

$wrapper = 'sudo /usr/local/sbin/opnmgr-update-wrapper';
$app_dir = '/var/www/opnsense';

// The steps and their failure handling are sysupdate_run() (inc/system_update.php); these are the real operations.
// sysupdate_run_audited() records the start and the result in the audit log (3.150.0).
sysupdate_run_audited([
    'wrapper' => function (string $verb) use ($wrapper): array {
        $output = [];
        $rc = 1;
        exec($wrapper . ' ' . escapeshellarg($verb) . ' 2>&1', $output, $rc);
        return [$rc, $output];
    },
    'backup_dir' => function () use ($app_dir): ?string {
        $dir = $app_dir . '/backups/pre-update-' . date('Y-m-d_H-i-s');
        $output = [];
        exec('mkdir -p ' . escapeshellarg($dir) . ' 2>&1', $output, $rc);
        return $rc === 0 ? $dir : null;
    },
    'db_backup' => function (string $dir): bool {
        // Credentials go in a private option file, never on the command line (visible to every local user in ps).
        // The dump is written owner-only, and mysqldump's stderr is kept out of the SQL file.
        $rc = 1;
        $dbDefaults = null;
        try {
            $dbDefaults = sysbackup_defaults_file(env('DB_HOST', 'localhost'), env('DB_USER', 'opnsense_user'), env('DB_PASS', ''));
            $oldUmask = umask(0077);
            $output = [];
            exec('mysqldump --defaults-extra-file=' . escapeshellarg($dbDefaults) . ' --single-transaction --no-tablespaces '
                 . escapeshellarg(env('DB_NAME', 'opnsense_fw')) . ' > ' . escapeshellarg($dir . '/database.sql') . ' 2>/dev/null', $output, $rc);
            umask($oldUmask);
        } catch (Throwable $e) {
            error_log('system_update_stream: database backup option file: ' . $e->getMessage());
        } finally {
            if ($dbDefaults !== null) { @unlink($dbDefaults); }
        }
        return $rc === 0;
    },
    'post_update' => function () use ($app_dir): ?int {
        if (!file_exists($app_dir . '/scripts/post_update.sh')) {
            return null;
        }
        $output = [];
        exec('bash ' . escapeshellarg($app_dir . '/scripts/post_update.sh') . ' 2>&1', $output, $rc);
        return $rc;
    },
    // 3.141.0: PHP security gates. The preflight runs the pulled release's checker through the wrapper (it lives in
    // the git checkout); the verification runs the deployed checker as www-data, which also stores the result.
    'php_security' => function (string $phase) use ($wrapper, $app_dir): ?array {
        $output = [];
        $rc = 1;
        if ($phase === 'preflight') {
            exec($wrapper . ' php-security-preflight 2>/dev/null', $output, $rc);
        } else {
            exec('/usr/bin/php ' . escapeshellarg($app_dir . '/scripts/php_security_check.php') . ' --json 2>/dev/null', $output, $rc);
        }
        $r = json_decode(implode("\n", $output), true);
        return is_array($r) && isset($r['status'], $r['checks']) ? $r : null;
    },
    'library_drift' => fn(): array => sysupdate_library_drift($app_dir),
    'commit' => fn(): string => is_file($app_dir . '/COMMIT') ? trim((string)file_get_contents($app_dir . '/COMMIT')) : '',
    'write_commit' => fn(string $sha): bool => file_put_contents($app_dir . '/COMMIT', $sha . "\n") !== false,
    'version' => fn(): string => file_exists($app_dir . '/VERSION') ? trim(file_get_contents($app_dir . '/VERSION')) : 'Unknown',
], 'sendEvent');
