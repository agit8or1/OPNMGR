<?php
/**
 * Configuration backups end to end: the scheduled jobs that queue, retry, prune and audit them, the endpoints that
 * delete and restore them, and OPNManager's own backup page.
 *
 * Run with: tests/lib/make_test_db.sh && DB_NAME=opnsense_fw_test php tests/backup_jobs_test.php
 *
 * Backups once failed silently for 37 days (fixed in 3.100.1): uploads were rejected, the job exited 1, and the run
 * was recorded as ok. So this suite runs the real jobs (scripts/automated_backup.php, cron/nightly_backups.php,
 * cron/prune_backups.php, scripts/check_backup_health.php) as processes and checks what they record - scheduled_tasks
 * outcome, system_logs level, exit code - especially when something fails. No firewall is contacted: the jobs only
 * queue commands, and the outcome of an upload is simulated the way api/upload_backup.php records it.
 *
 * Regressions pinned here:
 *  - nightly_backups.php (the 02:00 second pass) skipped every firewall that had any backup row today, and the 01:00
 *    run creates that row when it queues the upload - so a rejected upload was never retried.
 *  - the retention floor counted rows with no file, so a firewall whose uploads had been failing kept only its empty
 *    rows and lost its last real backup.
 *  - api/delete_backup.php deleted only the pre-3.12 file location (stored backups stayed on disk with no row) and
 *    echoed the session id and a CSRF token prefix on a CSRF failure.
 */

require_once __DIR__ . '/bootstrap.php';
require_once TEST_ROOT . '/inc/bootstrap_agent.php';
require_once TEST_ROOT . '/inc/backup_storage.php';
require_once TEST_ROOT . '/inc/agent_commands.php';
require_once __DIR__ . '/lib/cli_jobs.php';

$tag  = '__covbak_' . bin2hex(random_bytes(3));
$tmp  = sys_get_temp_dir() . '/covbak-' . getmypid() . '-' . bin2hex(random_bytes(3));
$store = "{$tmp}/store";
mkdir($store, 0700, true);
$asRoot = function_exists('posix_geteuid') && posix_geteuid() === 0;

$jobs = ['automated_backup', 'nightly_backups', 'prune_backups', 'check_backup_health'];
$restoreTasks = job_save_task_rows($jobs);
$savedStorage = db()->query("SELECT `value` FROM settings WHERE `name` = 'backup_storage_path'")->fetchColumn();
db()->prepare("INSERT INTO settings (`name`, `value`) VALUES ('backup_storage_path', ?) ON DUPLICATE KEY UPDATE `value` = VALUES(`value`)")->execute([$store]);

$maxBackup  = (int)db()->query('SELECT COALESCE(MAX(id), 0) FROM backups')->fetchColumn();
$maxCommand = (int)db()->query('SELECT COALESCE(MAX(id), 0) FROM firewall_commands')->fetchColumn();
$made = ['firewalls' => [], 'users' => []];

register_shutdown_function(function () use (&$made, $tmp, $restoreTasks, $savedStorage, $maxBackup, $maxCommand) {
    $try = function (string $sql, array $p = []) { try { db()->prepare($sql)->execute($p); } catch (Throwable $e) { echo "  cleanup: {$e->getMessage()}\n"; } };
    // The jobs queue for every eligible firewall in the database, not only this suite's: remove what they made.
    $try("DELETE FROM backups WHERE id > ? AND backup_file LIKE 'automated-backup-%'", [$maxBackup]);
    $try("DELETE FROM firewall_commands WHERE id > ? AND action = 'backup_upload' AND description LIKE 'Automated nightly configuration backup%'", [$maxCommand]);
    $try("DELETE FROM system_logs WHERE category = 'backup' AND message LIKE 'Nightly backup second pass:%' AND timestamp > NOW() - INTERVAL 1 HOUR");
    foreach ($made['firewalls'] as $id) {
        foreach (['DELETE FROM firewall_commands WHERE firewall_id = ?', 'DELETE FROM backups WHERE firewall_id = ?', 'DELETE FROM system_logs WHERE firewall_id = ?',
                  'DELETE FROM config_drift WHERE firewall_id = ?', 'DELETE FROM config_restores WHERE firewall_id = ?', 'DELETE FROM firewalls WHERE id = ?'] as $sql) {
            try { db()->prepare($sql)->execute([$id]); } catch (Throwable $e) { /* table may not exist in this schema */ }
        }
    }
    foreach ($made['users'] as $id) {
        $try('DELETE FROM users WHERE id = ?', [$id]);
    }
    $try("DELETE FROM settings WHERE `name` = 'backup_storage_path'");
    if ($savedStorage !== false) {
        $try("INSERT INTO settings (`name`, `value`) VALUES ('backup_storage_path', ?)", [$savedStorage]);
    }
    $restoreTasks();
    job_rmtree($tmp);
});

function bj_fw(string $name, string $status = 'online', ?string $checkin = 'NOW()'): int
{
    global $made, $tag;
    db()->prepare("INSERT INTO firewalls (hostname, ip_address, hardware_id, status, last_checkin, platform_family, platform_verified_at)
                   VALUES (?, '192.0.2.40', ?, ?, " . ($checkin ?? 'NULL') . ", 'opnsense', NOW())")
        ->execute(["{$tag}_{$name}.example.com", md5($name . random_bytes(8)), $status]);
    return $made['firewalls'][] = (int)db()->lastInsertId();
}
function bj_user(string $role): int
{
    global $made, $tag;
    // An admin without a second factor is sent to enrol (the MFA requirement), so give it one.
    db()->prepare('INSERT INTO users (username, password, role, is_active, totp_secret) VALUES (?, "x", ?, 1, ?)')
        ->execute(["{$tag}_{$role}", $role, $role === 'admin' ? 'JBSWY3DPEHPK3PXP' : null]);
    return $made['users'][] = (int)db()->lastInsertId();
}
/** Backup rows of a firewall, oldest first. */
function bj_rows_of(int $fw): array
{
    $s = db()->prepare('SELECT * FROM backups WHERE firewall_id = ? ORDER BY id');
    $s->execute([$fw]);
    return $s->fetchAll(PDO::FETCH_ASSOC);
}
function bj_commands_of(int $fw): array
{
    $s = db()->prepare("SELECT * FROM firewall_commands WHERE firewall_id = ? AND action = 'backup_upload' ORDER BY id");
    $s->execute([$fw]);
    return $s->fetchAll(PDO::FETCH_ASSOC);
}
function bj_gone(string $path): bool
{
    clearstatcache();   // filesize() above cached the file's stat
    return !file_exists($path);
}
function bj_exists_row(int $id): bool
{
    $s = db()->prepare('SELECT 1 FROM backups WHERE id = ?');
    $s->execute([$id]);
    return (bool)$s->fetchColumn();
}
/** A stored backup with real bytes, $days old. */
function bj_stored_backup(int $fw, int $days, string $dir): array
{
    if (!is_dir($dir)) {
        mkdir($dir, 0700, true);
    }
    $path = $dir . '/fw' . $fw . '-' . $days . '-' . bin2hex(random_bytes(3)) . '.xml';
    file_put_contents($path, "<?xml version=\"1.0\"?>\n<opnsense><system><hostname>covbak</hostname></system></opnsense>\n");
    db()->prepare("INSERT INTO backups (firewall_id, backup_file, backup_type, created_at, file_size, storage_path, checksum_sha256, validated, uploaded_at)
                   VALUES (?, ?, 'automated', NOW() - INTERVAL ? DAY, ?, ?, ?, 1, NOW() - INTERVAL ? DAY)")
        ->execute([$fw, basename($path), $days, filesize($path), $path, hash_file('sha256', $path), $days]);
    return ['id' => (int)db()->lastInsertId(), 'path' => $path];
}
/** A row whose upload never arrived, $days old. */
function bj_empty_backup(int $fw, int $days): int
{
    db()->prepare("INSERT INTO backups (firewall_id, backup_file, backup_type, created_at) VALUES (?, ?, 'automated', NOW() - INTERVAL ? DAY)")
        ->execute([$fw, 'automated-backup-' . $fw . '-empty-' . bin2hex(random_bytes(3)) . '.xml', $days]);
    return (int)db()->lastInsertId();
}
function bj_log_levels(int $fw, string $like): array
{
    $s = db()->prepare('SELECT level FROM system_logs WHERE firewall_id = ? AND message LIKE ? ORDER BY id');
    $s->execute([$fw, $like]);
    return $s->fetchAll(PDO::FETCH_COLUMN);
}

// ---------------------------------------------------------------------------------------------------------------
T::group('01:00 run: scripts/automated_backup.php queues a tracked upload per online firewall');

$fwOk      = bj_fw('ok');
$fwFail    = bj_fw('fail');
$fwPending = bj_fw('pending');
$fwOffline = bj_fw('offline', 'offline', 'NOW() - INTERVAL 3 DAY');

job_reset_task('automated_backup');
$r = job_run('scripts/automated_backup.php');
T::eq(0, $r['code'], 'the run exits 0 when every upload was queued');
T::eq('ok', job_task('automated_backup')['last_status'] ?? null, 'and records the run as ok');

foreach (['ok' => $fwOk, 'fail' => $fwFail, 'pending' => $fwPending] as $n => $id) {
    $rows = bj_rows_of($id);
    $cmds = bj_commands_of($id);
    T::ok(count($rows) === 1 && $rows[0]['backup_type'] === 'automated' && $rows[0]['uploaded_at'] === null,
        "{$n}: one automated row, not yet uploaded (it is created when queued)");
    $params = json_decode((string)($cmds[0]['parameters'] ?? ''), true);
    T::ok(count($cmds) === 1 && $cmds[0]['status'] === 'pending' && (int)$cmds[0]['is_raw'] === 0 && $cmds[0]['risk_level'] === 'LOW'
        && (int)($params['backup_id'] ?? 0) === (int)($rows[0]['id'] ?? -1),
        "{$n}: one structured LOW-risk backup_upload command linked to that row");
}
T::ok(str_contains((string)(bj_commands_of($fwOk)[0]['command'] ?? ''), 'backup_id=' . (bj_rows_of($fwOk)[0]['id'] ?? 'x'))
    && str_contains((string)(bj_commands_of($fwOk)[0]['command'] ?? ''), 'exit $RC'),
    'the queued shell carries the row id and fails with curl\'s exit code');
T::eq(['INFO'], bj_log_levels($fwOk, 'Automated backup queued:%'), 'the queueing is logged per firewall');
T::eq([], bj_rows_of($fwOffline), 'an offline firewall is not queued');

// Outcomes, recorded the way api/upload_backup.php records them.
$okRow = (int)bj_rows_of($fwOk)[0]['id'];
$tmpXml = "{$tmp}/upload.xml";
file_put_contents($tmpXml, "<?xml version=\"1.0\"?>\n<opnsense><system><hostname>ok</hostname></system></opnsense>\n");
$stored = store_firewall_backup($fwOk, $tmpXml, 'config.xml', $okRow);
db()->prepare("UPDATE firewall_commands SET status = 'completed', completed_at = NOW() WHERE firewall_id = ?")->execute([$fwOk]);
T::ok($stored['backup_id'] === $okRow && str_starts_with($stored['path'], $store . '/'), 'an arriving upload attaches to its queued row, under the configured store');

$failRow = (int)bj_rows_of($fwFail)[0]['id'];
db()->prepare("UPDATE firewall_commands SET status = 'failed', completed_at = NOW(), result = 'ERROR: backup upload failed (curl exit 22)' WHERE firewall_id = ?")->execute([$fwFail]);
record_backup_failure($fwFail, 'upload rejected: signature', $failRow);
$f = db()->query("SELECT last_backup_status, last_backup_error FROM firewalls WHERE id = {$fwFail}")->fetch(PDO::FETCH_ASSOC);
T::ok($f['last_backup_status'] === 'failed' && str_contains((string)$f['last_backup_error'], 'signature'), 'a rejected upload marks the firewall failed, with the reason');

// ---------------------------------------------------------------------------------------------------------------
T::group('02:00 run: cron/nightly_backups.php retries what did not arrive');

job_reset_task('nightly_backups');
$r = job_run('cron/nightly_backups.php');
T::eq(0, $r['code'], 'the second pass exits 0 when everything it tried was queued');
T::eq('ok', job_task('nightly_backups')['last_status'] ?? null, 'and records the run as ok');
T::eq(2, count(bj_rows_of($fwFail)), 'regression: the firewall whose upload was rejected gets a new backup row');
$retry = bj_commands_of($fwFail);
T::ok(count($retry) === 2 && $retry[1]['status'] === 'pending' && str_contains((string)$retry[1]['description'], 'second pass'),
    'and a new upload command, queued by the second pass');
T::eq(1, count(bj_rows_of($fwOk)), 'a firewall with a stored backup today is skipped');
T::ok(str_contains($r['out'], "skip {$tag}_ok.example.com: already has a stored backup today"), 'and the log says why');
T::eq(1, count(bj_rows_of($fwPending)), 'a firewall whose upload is still in flight is not queued twice');
T::ok(str_contains($r['out'], "skip {$tag}_pending.example.com: a backup command is already queued today"), 'and the log says why');
T::eq([], bj_rows_of($fwOffline), 'an unreachable firewall is not queued');
$sum = db()->query("SELECT level, message FROM system_logs WHERE category = 'backup' AND message LIKE 'Nightly backup second pass:%' ORDER BY id DESC LIMIT 1")->fetch(PDO::FETCH_ASSOC);
T::ok(($sum['level'] ?? '') === 'INFO' && preg_match('/\d+ queued, \d+ skipped, 0 failed/', (string)($sum['message'] ?? '')) === 1, 'the run summary is logged');

$before = (int)db()->query('SELECT COUNT(*) FROM backups')->fetchColumn();
$r = job_run('cron/nightly_backups.php', ['--dry-run']);
T::ok($r['code'] === 0 && str_contains($r['out'], '(dry run)'), '--dry-run reports');
T::eq($before, (int)db()->query('SELECT COUNT(*) FROM backups')->fetchColumn(), 'and creates no backup row');

// ---------------------------------------------------------------------------------------------------------------
T::group('scripts/check_backup_health.php: coverage counts files on disk, not rows');

job_reset_task('check_backup_health');
$r = job_run('scripts/check_backup_health.php', ['--json', '--log']);
$j = json_decode($r['out'], true) ?: [];
$byName = array_column($j['firewalls'] ?? [], null, 'firewall');
T::ok(($byName["{$tag}_ok.example.com"]['covered'] ?? null) === true, 'a firewall with a stored file today is covered');
T::ok(($byName["{$tag}_fail.example.com"]['covered'] ?? null) === false && array_key_exists('latest_verified', $byName["{$tag}_fail.example.com"] ?? [])
    && $byName["{$tag}_fail.example.com"]['latest_verified'] === null,
    'a firewall with two rows but no file is uncovered');
T::eq(1, $r['code'], 'an uncovered firewall fails the check (exit 1)');
$t = job_task('check_backup_health');
T::ok(($t['last_status'] ?? '') === 'failed' && str_contains((string)$t['last_message'], 'uncovered'), 'and the run is recorded as failed, not ok');
$verdict = db()->query("SELECT level, message FROM system_logs WHERE category = 'backup' AND message LIKE 'Backup coverage:%' ORDER BY id DESC LIMIT 1")->fetch(PDO::FETCH_ASSOC);
T::ok(($verdict['level'] ?? '') === 'ERROR' && str_contains((string)$verdict['message'], "{$tag}_fail.example.com"), '--log records an ERROR naming the uncovered firewall');
db()->exec("DELETE FROM system_logs WHERE category = 'backup' AND message LIKE 'Backup coverage:%' AND timestamp > NOW() - INTERVAL 1 HOUR");

$r = job_run('scripts/check_backup_health.php', ['--days=1']);
T::ok(str_contains($r['out'], "UNCOVERED {$tag}_fail.example.com") && str_contains($r['out'], 'no verified backup on record'), 'the text report lists it as UNCOVERED');

if ($asRoot) {
    echo "  (skipped: the unreadable-store case needs a non-root user)\n";
} else {
    $fwLocked = bj_fw('locked');
    $locked = bj_stored_backup($fwLocked, 0, "{$tmp}/locked");
    chmod("{$tmp}/locked", 0);
    $r = job_run('scripts/check_backup_health.php', ['--log']);
    chmod("{$tmp}/locked", 0700);
    T::eq(3, $r['code'], 'a store this user cannot read refuses to answer (exit 3) instead of reporting backups missing');
    T::ok(str_contains($r['err'], 'Coverage cannot be determined'), 'and says so');
    T::eq('failed', job_task('check_backup_health')['last_status'] ?? null, 'the run is recorded as failed');
    $e = db()->query("SELECT level FROM system_logs WHERE category = 'backup' AND message LIKE 'Backup health check could not read%' ORDER BY id DESC LIMIT 1")->fetchColumn();
    T::eq('ERROR', $e, 'and logged as an ERROR');
    db()->exec("DELETE FROM system_logs WHERE category = 'backup' AND message LIKE 'Backup health check could not read%' AND timestamp > NOW() - INTERVAL 1 HOUR");
    db()->prepare('DELETE FROM backups WHERE firewall_id = ?')->execute([$fwLocked]);
}

// ---------------------------------------------------------------------------------------------------------------
T::group('Retention: the floor protects real backups, not empty rows');

// Uploads have been failing: three recent rows with no file, and the last two real backups long out of the window.
$fwStale = bj_fw('stale', 'offline', 'NOW() - INTERVAL 30 DAY');
$real1 = bj_stored_backup($fwStale, 4000, "{$tmp}/stale");
$real2 = bj_stored_backup($fwStale, 4100, "{$tmp}/stale");
// The first empty row must be well inside the 24-hour reaping grace window: created exactly one day old it crossed the
// boundary a second later, and a slow run (CI) reaped it.
$empties = [bj_empty_backup($fwStale, 1), bj_empty_backup($fwStale, 2), bj_empty_backup($fwStale, 3)];
db()->prepare('UPDATE backups SET created_at = NOW() - INTERVAL 12 HOUR WHERE id = ?')->execute([$empties[0]]);

T::eq([], find_expired_backups(3650, 3, $fwStale), 'regression: three empty rows do not use up a floor of three');
$exp = array_map(fn($r) => (int)$r['id'], find_expired_backups(3650, 1, $fwStale));
T::eq([$real2['id']], $exp, 'with a floor of one, only the older real backup expires');
$exp = array_map(fn($r) => (int)$r['id'], find_expired_backups(1, 1, $fwStale));
T::eq([$real2['id'], $empties[2], $empties[1]], $exp, 'empty rows past the window expire; the newest real backup never does');
$report = prune_expired_backups(false, 3650, 1, $fwStale);
T::ok($report['candidates'] === 1 && $report['deleted'] === 0 && bj_exists_row($real2['id']), 'a dry run counts and deletes nothing');

job_reset_task('prune_backups');
$r = job_run('cron/prune_backups.php', ['--days=3650', '--floor=1']);
T::ok($r['code'] === 0 && str_contains($r['out'], 'DRY RUN') && bj_exists_row($real2['id']) && is_file($real2['path']), 'the job reports by default and deletes nothing');
T::eq('ok', job_task('prune_backups')['last_status'] ?? null, 'a report-only run is recorded ok');

$r = job_run('cron/prune_backups.php', ['--apply', '--days=3650', '--floor=1', '--no-reap']);
T::eq(0, $r['code'], '--apply exits 0 when everything went');
T::ok(!bj_exists_row($real2['id']) && bj_gone($real2['path']), 'the expired backup is gone, file first and then the row');
T::ok(bj_exists_row($real1['id']) && is_file($real1['path']), "the firewall's newest real backup is kept, with its file");
T::ok(bj_exists_row($empties[0]), '--no-reap leaves rows without a file alone');

if (!$asRoot) {
    // A file that cannot be deleted keeps its row, and the run fails.
    $old = bj_stored_backup($fwStale, 4200, "{$tmp}/ro");
    chmod("{$tmp}/ro", 0500);
    job_reset_task('prune_backups');
    $r = job_run('cron/prune_backups.php', ['--apply', '--days=3650', '--floor=1', '--no-reap']);
    chmod("{$tmp}/ro", 0700);
    T::eq(1, $r['code'], 'a backup file that cannot be deleted fails the run (exit 1)');
    T::ok(str_contains($r['out'], "WARNING: backup {$old['id']}: could not delete"), 'and names it');
    T::ok(bj_exists_row($old['id']) && is_file($old['path']), 'its row is kept so the file is still accounted for');
    T::eq('failed', job_task('prune_backups')['last_status'] ?? null, 'and the run is recorded as failed, not ok');
}

$reap = reap_fileless_backups(false, 24);
$mine = array_values(array_filter($reap['rows'], fn($r) => in_array($r['id'], $empties, true)));
T::eq([$empties[1], $empties[2]], array_column($mine, 'id'), 'reaping considers only empty rows past the grace window');
T::eq('upload never arrived', $mine[0]['reason'] ?? null, 'and says why');

// ---------------------------------------------------------------------------------------------------------------
T::group('api/delete_backup.php');

$csrf = str_repeat('d', 64);
$admin = job_session(bj_user('admin'), 'admin', $csrf);
$tech  = job_session(bj_user('technician'), 'technician', $csrf);
$del = fn(array $session, array $body, string $method = 'POST') => call_endpoint('api/delete_backup.php', ['method' => $method, 'session' => $session, 'body' => $body]);

// The endpoint only ever unlinks a file inside the backup storage root (or the legacy directory), whatever a row's
// storage_path says, so these files live under a storage root configured for this group.
$prevRoot = db()->query("SELECT `value` FROM settings WHERE `name` = 'backup_storage_path'")->fetchColumn();
db()->prepare("INSERT INTO settings (`name`, `value`) VALUES ('backup_storage_path', ?) ON DUPLICATE KEY UPDATE `value` = VALUES(`value`)")
    ->execute([$tmp]);
$victim = bj_stored_backup($fwStale, 5, "{$tmp}/del");
$r = $del($tech, ['backup_id' => $victim['id'], 'csrf' => $csrf]);
T::ok(bj_exists_row($victim['id']) && is_file($victim['path']), 'a technician cannot delete a backup');
$r = $del($admin, ['backup_id' => $victim['id'], 'csrf' => $csrf], 'GET');
T::eq(405, $r['status'], 'GET is refused');
$r = $del($admin, ['backup_id' => $victim['id'], 'csrf' => 'wrong']);
T::ok($r['status'] === 403 && bj_exists_row($victim['id']), 'a bad CSRF token is refused');
T::ok(!isset($r['json']['debug']) && !str_contains($r['body'], 'session') && !str_contains($r['body'], substr($csrf, 0, 10)),
    'regression: the refusal no longer echoes the session id or a token prefix');
$r = $del($admin, ['backup_id' => 0, 'csrf' => $csrf]);
T::eq(400, $r['status'], 'a missing id is refused');
$r = $del($admin, ['backup_id' => 2147480000, 'csrf' => $csrf]);
T::eq(404, $r['status'], 'an unknown id is 404');
$r = $del($admin, ['backup_id' => $victim['id'], 'csrf' => $csrf]);
T::ok($r['status'] === 200 && ($r['json']['success'] ?? false) === true && !bj_exists_row($victim['id']), 'an admin deletes the backup row');
T::ok(bj_gone($victim['path']), 'regression: and its stored file, not only the pre-3.12 location');
T::eq(['INFO'], bj_log_levels($fwStale, 'Backup deleted for firewall:%'), 'the deletion is logged');
if (!$asRoot) {
    $hidden = bj_stored_backup($fwStale, 6, "{$tmp}/hidden");
    chmod("{$tmp}/hidden", 0);
    $r = $del($admin, ['backup_id' => $hidden['id'], 'csrf' => $csrf]);
    chmod("{$tmp}/hidden", 0700);
    T::ok($r['status'] === 409 && bj_exists_row($hidden['id']) && is_file($hidden['path']), 'a file the server cannot read keeps its row (409), as retention does');
}
if ($prevRoot === false) {
    db()->exec("DELETE FROM settings WHERE `name` = 'backup_storage_path'");
} else {
    db()->prepare("UPDATE settings SET `value` = ? WHERE `name` = 'backup_storage_path'")->execute([$prevRoot]);
}

// ---------------------------------------------------------------------------------------------------------------
T::group('api/restore_backup.php');

$restore = fn(array $session, array $body, string $method = 'POST') => call_endpoint('api/restore_backup.php', ['method' => $method, 'session' => $session, 'body' => $body]);
$good = bj_stored_backup($fwOk, 0, "{$tmp}/restore");
$cmdsBefore = count(db()->query("SELECT id FROM firewall_commands WHERE firewall_id = {$fwOk}")->fetchAll());
$r = $restore($tech, ['backup_id' => $good['id'], 'csrf' => $csrf, 'validate_only' => 1]);
T::eq(403, $r['status'], 'a technician may not restore (backup.restore is admin only)');
T::eq(405, $restore($admin, ['backup_id' => $good['id']], 'GET')['status'], 'GET is refused');
T::eq(403, $restore($admin, ['backup_id' => $good['id'], 'csrf' => 'nope'])['status'], 'a bad CSRF token is refused');
T::eq(400, $restore($admin, ['backup_id' => 0, 'csrf' => $csrf])['status'], 'a missing id is refused');
$r = $restore($admin, ['backup_id' => $good['id'], 'csrf' => $csrf, 'validate_only' => 1]);
T::ok(($r['json']['success'] ?? null) === false && str_contains((string)($r['json']['message'] ?? ''), 'not a designated lab device'),
    'an intact backup is still refused on a firewall where restore is untested and that is not a lab device');
$r = $restore($admin, ['backup_id' => $failRow, 'csrf' => $csrf, 'validate_only' => 1]);
T::ok(($r['json']['success'] ?? null) === false && str_contains((string)$r['json']['message'], 'missing on disk'), 'a row whose upload never arrived cannot be restored');
file_put_contents($good['path'], "<?xml version=\"1.0\"?>\n<opnsense><tampered/></opnsense>\n");
$r = $restore($admin, ['backup_id' => $good['id'], 'csrf' => $csrf, 'validate_only' => 1]);
T::ok(($r['json']['success'] ?? null) === false && str_contains((string)$r['json']['message'], 'checksum'), 'a file changed since it was stored is refused');
$r = $restore($admin, ['backup_id' => $good['id'], 'csrf' => $csrf, 'confirm' => 'wrong-host', 'reason' => 'test']);
T::eq(400, $r['status'], 'a restore that fails validation is refused');
T::eq($cmdsBefore, count(db()->query("SELECT id FROM firewall_commands WHERE firewall_id = {$fwOk}")->fetchAll()), 'and queues nothing for the firewall');

// ---------------------------------------------------------------------------------------------------------------
T::group('system_backup.php (OPNManager\'s own backup)');

$sys = "{$tmp}/sysbackups";
mkdir($sys, 0700, true);
putenv("OPNMGR_SYSBACKUP_DIR={$sys}");
$archive = 'opnmanager_backup_2026-12-01_01-02-03.tar.gz';
file_put_contents("{$sys}/{$archive}", 'archive-bytes-' . $tag);
file_put_contents("{$sys}/notes.txt", 'not an archive');
$page = fn(array $session, array $opt = []) => call_endpoint('system_backup.php', $opt + ['method' => 'GET', 'session' => $session]);

$r = $page($tech);
T::ok(!str_contains($r['body'], 'System backup and restore') && !str_contains($r['body'], $archive), 'a technician does not get the page');
$r = $page($tech, ['get' => ['download' => $archive]]);
T::ok(!str_contains($r['body'], 'archive-bytes-'), 'nor a download (the archives hold .env and keys)');
$r = $page($tech, ['method' => 'POST', 'post' => ['csrf' => $csrf, 'delete_backup' => 1, 'backup_file' => $archive]]);
T::ok(is_file("{$sys}/{$archive}"), 'nor can delete one');

$r = $page($admin);
T::ok(str_contains($r['body'], 'System backup and restore') && str_contains($r['body'], $archive), 'an admin sees the page and the archive');
T::ok(!str_contains($r['body'], 'notes.txt'), 'files the module did not write are not listed');
$r = $page($admin, ['get' => ['download' => $archive]]);
T::eq('archive-bytes-' . $tag, $r['body'], 'an admin downloads the archive');
T::eq(1, (int)db()->query("SELECT COUNT(*) FROM audit_log WHERE action = 'system_backup.download' AND metadata LIKE '%{$archive}%' AND occurred_at > NOW() - INTERVAL 1 HOUR")->fetchColumn(), 'and the download is audited');
T::eq(404, $page($admin, ['get' => ['download' => 'notes.txt']])['status'], 'a file the module did not write cannot be downloaded');
T::eq(404, $page($admin, ['get' => ['download' => '../../.env']])['status'], 'nor a path outside the directory');

$r = $page($admin, ['method' => 'POST', 'post' => ['csrf' => 'bad', 'delete_backup' => 1, 'backup_file' => $archive]]);
T::ok(str_contains($r['body'], 'CSRF validation failed') && is_file("{$sys}/{$archive}"), 'a POST without the CSRF token does nothing');
$r = $page($admin, ['method' => 'POST', 'post' => ['csrf' => $csrf, 'delete_backup' => 1, 'backup_file' => 'notes.txt']]);
T::ok(str_contains($r['body'], 'Invalid backup file') && is_file("{$sys}/notes.txt"), 'delete refuses a name the module did not write');
$r = $page($admin, ['method' => 'POST', 'post' => ['csrf' => $csrf, 'restore_backup' => 1, 'backup_file' => '../' . $archive]]);
T::ok(str_contains($r['body'], 'Invalid backup file'), 'restore refuses a path');
$r = $page($admin, ['method' => 'POST', 'post' => ['csrf' => $csrf, 'restore_uploaded' => 1]]);
T::ok(str_contains($r['body'], 'No file uploaded'), 'restore of an upload with no file is refused');
$r = $page($admin, ['method' => 'POST', 'post' => ['csrf' => $csrf, 'delete_backup' => 1, 'backup_file' => $archive]]);
T::ok(str_contains($r['body'], "Backup deleted: {$archive}") && !is_file("{$sys}/{$archive}"), 'an admin deletes an archive');
T::eq(1, (int)db()->query("SELECT COUNT(*) FROM audit_log WHERE action = 'system_backup.delete' AND metadata LIKE '%{$archive}%' AND occurred_at > NOW() - INTERVAL 1 HOUR")->fetchColumn(), 'and the deletion is audited');
db()->exec("DELETE FROM audit_log WHERE action LIKE 'system_backup.%' AND metadata LIKE '%{$archive}%'");

exit(T::summary());
