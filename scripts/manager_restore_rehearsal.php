<?php
/**
 * Isolated restore rehearsal of an OPNManager backup (docs/MANAGER_RECOVERY.md, roadmap backup.self).
 *
 *   php scripts/manager_restore_rehearsal.php --archive <file> [--key <secret-key-file>]
 *       [--db opnsense_fw_test_rehearsal] [--keep] [--json]
 *
 * <file> is a System backup archive (opnmanager_backup_*.tar.gz) or a sealed off-host copy (*.opnmgr-sealed, which
 * needs --key, the recipient secret key). The rehearsal:
 *
 *   1. opens the archive (a sealed copy is decrypted into a private temporary directory) and refuses a copy from a
 *      newer OPNManager than this code;
 *   2. imports its database into a DISPOSABLE database whose name must start with opnsense_fw_test (never the live
 *      one, never the database this process is configured for), emptied first;
 *   3. marks the restored copy PAUSED before anything else runs (settings.instance_paused = 1), then applies this
 *      code's pending migrations to it;
 *   4. starts the restored copy as separate PHP processes with that database, a new instance id, the archive's
 *      master key (held in the process environment, never written to disk) and SYNTHETIC values for every other
 *      secret setting, an empty synthetic key directory and backup directory; those processes verify that the
 *      instance is paused and cannot dispatch, decrypt the canary (or a stored secret), load roles and customer
 *      scopes, inspect the newest backup row and the restored queue, and render System backup > Recovery;
 *   5. reports the elapsed time, the newest data timestamp in the archive (the maximum potential data loss is
 *      "now - that"), and the manual steps a real recovery would still need;
 *   6. drops what it created (the database tables, the temporary directory) unless --keep.
 *
 * It never writes to the live database, the application's .env, the key directory or the backup directory, and the
 * restored copy sends nothing (paused). Exit codes: 0 rehearsal passed, 1 a check failed or the archive was refused,
 * 2 usage.
 *
 * @since 3.150.0
 */

declare(strict_types=1);

if (PHP_SAPI !== 'cli') {
    http_response_code(403);
    exit("manager_restore_rehearsal.php may only be run from the command line\n");
}

const RR_DB_PATTERN = '/^opnsense_fw_test[A-Za-z0-9_]*$/D';
const RR_KEEP_ENV = ['DB_HOST', 'DB_USER', 'DB_PASS'];
const RR_PASS_ENV = ['APP_ENV', 'APP_DEBUG', 'APP_TIMEZONE', 'APP_URL', 'DB_NAME', 'OPNMGR_MASTER_KEY'];

$rrChild = null;
foreach ($argv as $a) {
    if (str_starts_with($a, '--child=')) {
        $rrChild = substr($a, 8);
    }
}
if ($rrChild !== null) {
    require __DIR__ . '/lib/rehearsal_child.php';
    exit(rr_child_main($rrChild));
}

require_once __DIR__ . '/../inc/bootstrap_agent.php';
require_once __DIR__ . '/../inc/system_backup.php';
require_once __DIR__ . '/../inc/manager_offhost.php';

/** Value of --name <v> / --name=<v>. */
function rr_opt(array $argv, string $name): ?string
{
    foreach ($argv as $i => $a) {
        if ($a === "--{$name}") {
            return $argv[$i + 1] ?? null;
        }
        if (str_starts_with($a, "--{$name}=")) {
            return substr($a, strlen($name) + 3);
        }
    }
    return null;
}

/** Run one timed step; a step returns ['ok' => bool, ...] and a failure stops the rehearsal. */
function rr_step(array &$report, string $name, callable $fn): array
{
    $t = microtime(true);
    try {
        $r = $fn();
    } catch (Throwable $e) {
        $r = ['ok' => false, 'error' => $e->getMessage()];
    }
    $r['seconds'] = round(microtime(true) - $t, 3);
    $report['steps'][$name] = $r;
    if (empty($r['ok'])) {
        throw new RuntimeException("{$name}: " . ($r['error'] ?? 'failed'));
    }
    return $r;
}

/** A PDO on the server without selecting a database. */
function rr_server_pdo(): PDO
{
    return new PDO(sprintf('mysql:host=%s;charset=utf8mb4', DB_HOST), DB_USER, DB_PASS, [PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION]);
}

/** Create the target database, or empty it when it exists. @return array{ok:bool, created:bool, error?:string} */
function rr_prepare_target(string $target): array
{
    $pdo = rr_server_pdo();
    $exists = $pdo->prepare('SELECT COUNT(*) FROM information_schema.SCHEMATA WHERE SCHEMA_NAME = ?');
    $exists->execute([$target]);
    if ((int)$exists->fetchColumn() === 0) {
        try {
            $pdo->exec('CREATE DATABASE `' . $target . '` DEFAULT CHARACTER SET utf8mb4 COLLATE utf8mb4_general_ci');
        } catch (Throwable $e) {
            return ['ok' => false, 'created' => false, 'error' => "the database {$target} does not exist and this account cannot create it; create it (empty) and grant access first"];
        }
        return ['ok' => true, 'created' => true];
    }
    rr_empty_database($target);
    return ['ok' => true, 'created' => false];
}

/** Drop every table and view in $target (an opnsense_fw_test* database). */
function rr_empty_database(string $target): void
{
    if (!preg_match(RR_DB_PATTERN, $target)) {
        throw new RuntimeException('refusing to empty a database that is not opnsense_fw_test*');
    }
    $pdo = rr_server_pdo();
    $s = $pdo->prepare('SELECT TABLE_NAME, TABLE_TYPE FROM information_schema.TABLES WHERE TABLE_SCHEMA = ?');
    $s->execute([$target]);
    $pdo->exec('SET FOREIGN_KEY_CHECKS = 0');
    foreach ($s->fetchAll(PDO::FETCH_NUM) as [$name, $type]) {
        if (!preg_match('/^[A-Za-z0-9_]+$/', (string)$name)) {
            throw new RuntimeException('unexpected object name in the target database');
        }
        $pdo->exec(($type === 'VIEW' ? 'DROP VIEW IF EXISTS ' : 'DROP TABLE IF EXISTS ') . "`{$target}`.`{$name}`");
    }
    $pdo->exec('SET FOREIGN_KEY_CHECKS = 1');
}

/** A PDO on the restored database. */
function rr_target_pdo(string $target): PDO
{
    return new PDO(sprintf('mysql:host=%s;dbname=%s;charset=utf8mb4', DB_HOST, $target), DB_USER, DB_PASS, [PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION]);
}

/** Open the archive: decrypt a sealed copy into $work. @return array{ok:bool, archive?:string, header?:array, error?:string} */
function rr_open_archive(string $file, ?string $keyFile, string $work): array
{
    if (!is_file($file) || !is_readable($file)) {
        return ['ok' => false, 'error' => 'the archive cannot be read'];
    }
    $fh = fopen($file, 'rb');
    $magic = (string)fread($fh, 8);
    fclose($fh);
    if ($magic !== OFFHOST_MAGIC) {
        return ['ok' => true, 'archive' => $file, 'sealed' => false];
    }
    $h = offhost_read_header($file);
    if (!$h['ok']) {
        return $h;
    }
    $why = offhost_compatibility($h['header']);
    if ($why !== null) {
        return ['ok' => false, 'error' => $why];
    }
    $raw = ($keyFile !== null && is_readable($keyFile)) ? offhost_parse_secret_key((string)file_get_contents($keyFile)) : null;
    if ($raw === null) {
        return ['ok' => false, 'error' => 'a sealed copy needs --key with the recipient secret key'];
    }
    $r = offhost_decrypt_file($file, $work . '/archive.tar.gz', $raw);
    sodium_memzero($raw);
    return $r['ok'] ? ['ok' => true, 'archive' => $work . '/archive.tar.gz', 'sealed' => true, 'header' => $r['header']] : $r;
}

/**
 * Run only the rehearsal's fixed tasks. No shell, inherited tar options or
 * stderr pipe (a full second pipe can deadlock while PHP reads stdout).
 * @return array{0:int,1:string}
 */
function rr_capture(string $task, array $env, string $archive = '', string $member = ''): array
{
    $argv = match ($task) {
        'verify', 'render' => [PHP_BINARY, __FILE__, '--child=' . $task],
        'migrate' => [PHP_BINARY, __DIR__ . '/migrate.php'],
        'list' => ['/usr/bin/tar', '--force-local', '-tzf', $archive],
        'read' => ['/usr/bin/tar', '--force-local', '-xzOf', $archive, '--', $member],
        default => throw new RuntimeException('unsupported rehearsal task'),
    };
    if ($task === 'list' || $task === 'read') {
        $env = ['PATH' => '/usr/bin:/bin', 'LC_ALL' => 'C'];
    }
    $p = proc_open($argv, [
        0 => ['file', '/dev/null', 'r'],
        1 => ['pipe', 'w'],
        2 => ['file', '/dev/null', 'w'],
    ], $pipes, dirname(__DIR__), $env);
    if (!is_resource($p)) { throw new RuntimeException('cannot start rehearsal task'); }
    $limit = 8 * 1024 * 1024;
    $output = stream_get_contents($pipes[1], $limit + 1);
    fclose($pipes[1]);
    $rc = proc_close($p);
    if ($output === false || strlen($output) > $limit) {
        throw new RuntimeException('invalid or oversized rehearsal output');
    }
    return [$rc, $output];
}

/** Read optional metadata only from the directory containing the one SQL dump. */
function rr_archive_member(string $archive, array $list, string $member): string
{
    $matches = array_keys($list, $member, true);
    if (!$matches) { return ''; }
    if (count($matches) !== 1) { throw new RuntimeException('duplicate archive metadata'); }
    [$rc, $text] = rr_capture('read', [], $archive, $member);
    if ($rc !== 0) { throw new RuntimeException('cannot read archive metadata'); }
    return $text;
}

/** KEY=VALUE lines of an env file. @return array<string,string> */
function rr_parse_env(string $text): array
{
    $env = [];
    foreach (preg_split('/\R/', $text) ?: [] as $line) {
        if (preg_match('/^\s*([A-Z][A-Z0-9_]*)\s*=\s*(.*)$/', $line, $m)) {
            $v = trim($m[2]);
            if (strlen($v) >= 2 && ($v[0] === '"' || $v[0] === "'") && $v[strlen($v) - 1] === $v[0]) {
                $v = substr($v, 1, -1);
            }
            $env[$m[1]] = $v;
        }
    }
    return $env;
}

/**
 * The restored copy's process environment: the server credentials of this host, the target database, the archive's
 * master key, and a synthetic value for every other setting either .env names.
 */
function rr_child_env(string $target, array $archiveEnv, string $work): array
{
    $live = rr_parse_env(is_readable(dirname(__DIR__) . '/.env') ? (string)file_get_contents(dirname(__DIR__) . '/.env') : '');
    $env = [];
    foreach (array_unique(array_merge(array_keys($live), array_keys($archiveEnv))) as $k) {
        if (!in_array($k, RR_KEEP_ENV, true) && !in_array($k, RR_PASS_ENV, true)) {
            $env[$k] = 'rehearsal-synthetic-' . bin2hex(random_bytes(8));
        }
    }
    foreach (['APP_ENV', 'APP_DEBUG', 'APP_TIMEZONE', 'APP_URL'] as $k) {
        if (isset($archiveEnv[$k])) {
            $env[$k] = $archiveEnv[$k];
        }
    }
    $env['OPNMGR_RELEASE_SIGNING_KEY'] = base64_encode(sodium_crypto_sign_secretkey(sodium_crypto_sign_keypair()));
    $env['OPNMGR_MASTER_KEY'] = $archiveEnv['OPNMGR_MASTER_KEY'] ?? '';
    foreach (RR_KEEP_ENV as $k) {
        $env[$k] = (string)constant($k);
    }
    $env['DB_NAME'] = $target;
    $env['OPNMGR_INSTANCE_ID'] = 'rehearsal-' . bin2hex(random_bytes(6));
    $env['OPNMGR_SYSBACKUP_DIR'] = $work . '/backups';
    $env['OPNMGR_KEYS_DIR'] = $work . '/keys';
    $env['OPNMGR_REHEARSAL_WORKDIR'] = $work;
    $env['PATH'] = (string)getenv('PATH');
    return $env;
}

/** Run this script as the restored copy. @return array decoded JSON from the child, ok=false on failure */
function rr_run_child(string $mode, array $env): array
{
    if (!in_array($mode, ['verify', 'render'], true)) {
        throw new RuntimeException('unknown rehearsal child');
    }
    [$rc, $out] = rr_capture($mode, $env);
    // The child's last line is __RR__<json>; a page it renders may print anything before it.
    $json = preg_match('/__RR__(\{[^\n]*\})\s*$/', $out, $m) ? json_decode($m[1], true) : null;
    if (!is_array($json) || ($rc !== 0 && !empty($json['ok']))) {
        return ['ok' => false, 'error' => "the restored copy ({$mode}) exited {$rc}"];
    }
    return $json;
}

/** Manual steps a real recovery still needs, from what the rehearsal saw. @return string[] */
function rr_manual_steps(array $report): array
{
    $v = $report['steps']['verify'] ?? [];
    $steps = [
        'Install OPNManager ' . ($report['archive']['app_version'] ?? 'of the same version') . ' (or newer) on the recovery host and restore the database (System backup or scripts/manager_restore_rehearsal.php shows it works).',
        'Restore .env from the archive by hand; it holds OPNMGR_MASTER_KEY' . (($v['canary'] ?? '') === 'ok' ? ' (the rehearsal proved it decrypts this database).' : ' (the rehearsal could NOT prove it decrypts this database).'),
        'Restore the key directory by hand (' . (int)($report['archive']['key_files'] ?? 0) . ' firewall key file(s) in the archive) to /etc/opnmgr/keys, 0700, owned by the web server user.',
        'Restore OPNMGR_RELEASE_SIGNING_KEY from the archive .env: agents pin its public key and refuse updates signed with another.',
        'Point the manager name (DNS) at the recovery host; agents check in to it by name.',
        'Reconcile the restored queue: ' . (int)($v['queue']['pending'] ?? 0) . ' queued and ' . (int)($v['queue']['sent'] ?? 0) . ' sent command(s) were in the archive; cancel what is stale on Command queue.',
        'Stop the old installation if it still runs, then resume this one on System backup > Recovery.',
    ];
    if (!empty($report['steps']['migrate']['applied'])) {
        $steps[] = 'This code applied ' . (int)$report['steps']['migrate']['applied'] . ' migration(s) on top of the archive; the archive is older than this code.';
    }
    return $steps;
}

/** The whole rehearsal. @return array report */
function rr_main(array $argv): array
{
    $t0 = microtime(true);
    $file = rr_opt($argv, 'archive');
    $target = rr_opt($argv, 'db') ?? 'opnsense_fw_test_rehearsal';
    $report = ['ok' => false, 'target_database' => $target, 'steps' => [], 'started_at' => date('c')];
    if ($file === null) {
        return $report + ['error' => 'usage: --archive <file> [--key <secret-key-file>] [--db opnsense_fw_test_x] [--keep] [--json]', 'usage' => true];
    }
    if (!preg_match(RR_DB_PATTERN, $target) || strlen($target) > 64) {
        return $report + ['error' => 'the rehearsal database name must start with opnsense_fw_test (letters, digits, _)'];
    }
    if (strcasecmp($target, DB_NAME) === 0) {
        return $report + ['error' => 'the rehearsal database must not be the database this installation uses'];
    }
    $work = sys_get_temp_dir() . '/opnmgr-rehearsal-' . bin2hex(random_bytes(6));
    $old = umask(0077);
    mkdir($work . '/keys', 0700, true);
    mkdir($work . '/backups', 0700, true);
    umask($old);
    $created = false;
    try {
        rr_run_steps($report, $file, rr_opt($argv, 'key'), $target, $work, $created);
        $report['ok'] = true;
    } catch (Throwable $e) {
        $report['error'] = $e->getMessage();
    } finally {
        // A rejected input must never empty a database that this run did not prepare.
        if (!empty($report['steps']['prepare_database']['ok']) && !in_array('--keep', $argv, true)) {
            rr_cleanup($target, $created);
        }
        sysbackup_rmtree($work);
    }
    $report['elapsed_seconds'] = round(microtime(true) - $t0, 3);
    $report['manual_steps'] = rr_manual_steps($report);
    return $report;
}

function rr_cleanup(string $target, bool $created): void
{
    try {
        if ($created) {
            rr_server_pdo()->exec('DROP DATABASE IF EXISTS `' . $target . '`');
        } else {
            rr_empty_database($target);
        }
    } catch (Throwable $e) {
        error_log('OPNMGR: rehearsal cleanup failed: ' . $e->getMessage());
    }
}

function rr_run_steps(array &$report, string $file, ?string $keyFile, string $target, string $work, bool &$created): void
{
    $open = rr_step($report, 'open', fn() => rr_open_archive($file, $keyFile, $work));
    $archive = (string)$open['archive'];
    unset($report['steps']['open']['archive']);
    [$rc, $listing] = rr_capture('list', [], $archive);
    $list = explode("\n", rtrim($listing, "\n"));
    $dumps = array_values(preg_grep('#^(?:\./)?opnmgr_backup_[0-9_-]+/database\.sql$#D', $list) ?: []);
    if ($rc !== 0 || count($dumps) !== 1) {
        throw new RuntimeException('expected one database dump in a readable backup');
    }
    $prefix = dirname($dumps[0]);
    $meta = json_decode(rr_archive_member($archive, $list, $prefix . '/metadata.json'), true) ?: [];
    $archiveEnv = rr_parse_env(rr_archive_member($archive, $list, $prefix . '/env/.env'));
    $report['archive'] = [
        'sealed' => (bool)$open['sealed'], 'app_version' => (string)($meta['version'] ?? ($open['header']['app_version'] ?? 'unknown')),
        'taken_at' => (string)($meta['backup_date'] ?? ''), 'has_env' => $archiveEnv !== [], 'has_master_key' => ($archiveEnv['OPNMGR_MASTER_KEY'] ?? '') !== '',
        'key_files' => count(preg_grep('#/keys/id_firewall_[^/]+$#', $list) ?: []),
    ];
    $prep = rr_step($report, 'prepare_database', fn() => rr_prepare_target($target));
    $created = (bool)$prep['created'];
    rr_step($report, 'import', fn() => sysbackup_import_database($archive, ['host' => DB_HOST, 'user' => DB_USER, 'pass' => DB_PASS, 'name' => $target]));
    rr_step($report, 'pause', fn() => rr_pause_target($target));
    rr_step($report, 'version', fn() => rr_check_version($target));
    rr_step($report, 'migrate', fn() => rr_migrate($target));
    $env = rr_child_env($target, $archiveEnv, $work);
    $verify = rr_step($report, 'verify', fn() => rr_run_child('verify', $env));
    $report['newest_data_at'] = $verify['newest_data_at'] ?? null;
    $report['max_potential_data_loss_seconds'] = isset($verify['newest_data_at']) ? max(0, time() - (int)strtotime((string)$verify['newest_data_at'])) : null;
    rr_step($report, 'render', fn() => rr_run_child('render', $env));
}

/** Pause the restored copy before anything else can run against it. */
function rr_pause_target(string $target): array
{
    $up = rr_target_pdo($target)->prepare('INSERT INTO settings (name, value) VALUES (?, ?) ON DUPLICATE KEY UPDATE value = VALUES(value)');
    $up->execute(['instance_paused', '1']);
    $up->execute(['instance_paused_detail', json_encode(['reason' => 'restore rehearsal: restored copy starts paused', 'by' => 'manager_restore_rehearsal', 'at' => date('c')])]);
    return ['ok' => true];
}

/** Refuse a database from a newer OPNManager (a migration this code does not ship). */
function rr_check_version(string $target): array
{
    $applied = rr_target_pdo($target)->query('SELECT migration FROM schema_migrations')->fetchAll(PDO::FETCH_COLUMN);
    $code = offhost_code_migrations();
    $newer = array_values(array_diff(array_filter(array_map('strval', $applied), fn($m) => (bool)preg_match('/^\d{4}_/', $m)), $code));
    if ($newer) {
        return ['ok' => false, 'error' => 'version mismatch: the archive has migrations this code does not ship (' . implode(', ', array_slice($newer, 0, 3)) . ')'];
    }
    return ['ok' => true, 'applied_in_archive' => count($applied)];
}

/** Apply this code's pending migrations to the restored copy. */
function rr_migrate(string $target): array
{
    $before = (int)rr_target_pdo($target)->query('SELECT COUNT(*) FROM schema_migrations')->fetchColumn();
    $env = ['DB_NAME' => $target, 'PATH' => (string)getenv('PATH')];
    foreach (RR_KEEP_ENV as $k) {
        $env[$k] = (string)constant($k);
    }
    [$rc] = rr_capture('migrate', $env);
    if ($rc !== 0) {
        return ['ok' => false, 'error' => 'migrations failed in the rehearsal database'];
    }
    $after = (int)rr_target_pdo($target)->query('SELECT COUNT(*) FROM schema_migrations')->fetchColumn();
    return ['ok' => true, 'applied' => $after - $before];
}

$report = rr_main($argv);
if (in_array('--json', $argv, true)) {
    echo json_encode($report, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES) . "\n";
} else {
    echo ($report['ok'] ? 'REHEARSAL PASSED' : 'REHEARSAL FAILED: ' . ($report['error'] ?? '')) . "\n";
    foreach ($report['steps'] as $name => $s) {
        printf("  %-17s %-4s %7.3f s%s\n", $name, empty($s['ok']) ? 'FAIL' : 'ok', $s['seconds'], empty($s['error']) ? '' : '  ' . $s['error']);
    }
    printf("Elapsed: %.3f s\n", $report['elapsed_seconds'] ?? 0);
    if (!empty($report['newest_data_at'])) {
        printf("Newest data in the archive: %s (maximum potential data loss now: %d s)\n", $report['newest_data_at'], $report['max_potential_data_loss_seconds']);
    }
    echo "Manual steps for a real recovery:\n";
    foreach ($report['manual_steps'] as $i => $s) {
        echo '  ' . ($i + 1) . ". {$s}\n";
    }
}
exit(!empty($report['usage']) ? 2 : ($report['ok'] ? 0 : 1));
