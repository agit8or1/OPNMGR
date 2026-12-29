<?php
/**
 * Backup and restore of OPNManager itself (system_backup.php).
 *
 * A backup is opnmanager_backup_<timestamp>.tar.gz holding one top-level
 * directory opnmgr_backup_<timestamp>/ with:
 *   database.sql    mysqldump of DB_NAME
 *   env/.env        the installation's .env (database credentials, master key)
 *   keys/           the firewall SSH keys and the enrolment key, from the key
 *                   directory the application uses (sysbackup_keys_dir())
 *   metadata.json
 *
 * The archive carries secrets, so it is written 0600 into a 0700 directory.
 *
 * Restore replaces the DATABASE only. It never writes files into the web root:
 * an earlier version copied every configs/* member of an uploaded archive into
 * inc/, which made any uploaded file executable PHP. .env and keys/ are restored
 * by hand (sysbackup_manual_restore_steps()), because a wrong master key makes
 * every stored secret unreadable and that needs a person deciding to do it.
 *
 * Credentials never appear in a command line: mysqldump and mysql read them from
 * a 0600 --defaults-extra-file that is removed immediately afterwards.
 *
 * Covered by tests/system_backup_test.php.
 */

declare(strict_types=1);

const SYSBACKUP_PREFIX = 'opnmanager_backup_';
const SYSBACKUP_KEEP = 10;

function sysbackup_dir(): string
{
    $d = getenv('OPNMGR_SYSBACKUP_DIR');
    return ($d !== false && $d !== '') ? rtrim($d, '/') : '/var/backups/opnmanager';
}

/**
 * The key directory the application actually reads: /etc/opnmgr/keys when it
 * exists (the installer's location, owned by the web server user), otherwise
 * keys/ under the application root, the same order inc/enrollment_key.php uses.
 * Before 3.146.3 the backup always copied <root>/keys; on installations where
 * that is a stale copy the web server cannot read, every backup failed, and
 * where it was readable the backup missed the enrolment key.
 * OPNMGR_KEYS_DIR overrides it (tests).
 */
function sysbackup_keys_dir(string $appRoot): ?string
{
    $env = getenv('OPNMGR_KEYS_DIR');
    if ($env !== false && $env !== '') {
        return is_dir($env) ? rtrim($env, '/') : null;
    }
    foreach (['/etc/opnmgr/keys', rtrim($appRoot, '/') . '/keys'] as $d) {
        if (is_dir($d)) {
            return $d;
        }
    }
    return null;
}

/** A backup file name this module would have written, and nothing else. */
function sysbackup_valid_name(string $name): bool
{
    return (bool)preg_match('/^' . SYSBACKUP_PREFIX . '\d{4}-\d{2}-\d{2}_\d{2}-\d{2}-\d{2}(?:_[a-z0-9]{1,16})?\.(?:tar\.gz|tgz)$/', $name);
}

/**
 * Write a private MySQL option file with the connection credentials.
 * @return string path; the caller unlinks it
 */
function sysbackup_defaults_file(string $host, string $user, string $pass): string
{
    $old = umask(0077);
    $f = tempnam(sys_get_temp_dir(), 'opnmgr-my');
    umask($old);
    if ($f === false) {
        throw new RuntimeException('cannot create a temporary option file');
    }
    chmod($f, 0600);
    $q = fn(string $v) => '"' . addcslashes($v, "\\\"") . '"';
    file_put_contents($f, "[client]\nhost=" . $q($host) . "\nuser=" . $q($user) . "\npassword=" . $q($pass) . "\n");
    return $f;
}

/** mysqldump command for the database (no credentials in it). */
function sysbackup_dump_command(string $defaultsFile, string $dbName, string $outFile): string
{
    // DEFINER clauses name the dumping account (often root); a restore by the
    // application user cannot recreate a view owned by someone else.
    return sprintf(
        "mysqldump --defaults-extra-file=%s --single-transaction --no-tablespaces --routines --triggers %s | sed -E 's/DEFINER=`[^`]+`@`[^`]+`//g' > %s",
        escapeshellarg($defaultsFile),
        escapeshellarg($dbName),
        escapeshellarg($outFile)
    );
}

function sysbackup_rmtree(string $path): void
{
    if ($path === '' || $path === '/' || !file_exists($path)) {
        return;
    }
    exec('rm -rf ' . escapeshellarg($path));
}

/**
 * Create a backup.
 * @param array{host:string,user:string,pass:string,name:string} $db
 * @return array{ok:bool,name?:string,error?:string}
 */
function sysbackup_create(string $appRoot, array $db, string $version): array
{
    $dir = sysbackup_dir();
    if (!is_dir($dir) && !@mkdir($dir, 0700, true)) {
        return ['ok' => false, 'error' => "cannot create {$dir}"];
    }
    @chmod($dir, 0700);

    $stamp = date('Y-m-d_H-i-s');
    $base = 'opnmgr_backup_' . $stamp;
    $name = SYSBACKUP_PREFIX . $stamp . '.tar.gz';
    if (file_exists("{$dir}/{$name}")) {
        $name = SYSBACKUP_PREFIX . $stamp . '_' . bin2hex(random_bytes(3)) . '.tar.gz';
    }
    $work = sys_get_temp_dir() . '/opnmgr-sysbackup-' . bin2hex(random_bytes(6));
    $old = umask(0077);
    $defaults = null;
    try {
        if (!mkdir("{$work}/{$base}", 0700, true)) {
            throw new RuntimeException('cannot create a working directory');
        }
        $defaults = sysbackup_defaults_file($db['host'], $db['user'], $db['pass']);
        $err = [];
        exec('bash -c ' . escapeshellarg('set -o pipefail; ' . sysbackup_dump_command($defaults, $db['name'], "{$work}/{$base}/database.sql")) . ' 2>&1', $err, $rc);
        if ($rc !== 0) {
            throw new RuntimeException('database export failed: ' . implode(' ', array_slice($err, 0, 3)));
        }

        if (is_file("{$appRoot}/.env")) {
            mkdir("{$work}/{$base}/env", 0700);
            copy("{$appRoot}/.env", "{$work}/{$base}/env/.env");
        }
        $keysDir = sysbackup_keys_dir($appRoot);
        if ($keysDir !== null) {
            if (!is_readable($keysDir) || !is_executable($keysDir)) {
                throw new RuntimeException("the key directory {$keysDir} is not readable by " . sysbackup_process_user());
            }
            exec('cp -a ' . escapeshellarg($keysDir) . ' ' . escapeshellarg("{$work}/{$base}/keys") . ' 2>&1', $err, $rc);
            if ($rc !== 0) {
                throw new RuntimeException("copying the key directory {$keysDir} failed");
            }
        }
        file_put_contents("{$work}/{$base}/metadata.json", json_encode([
            'format' => 2,
            'backup_date' => date('c'),
            'version' => $version,
            'database' => $db['name'],
            'keys_from' => $keysDir,
            'contains' => array_values(array_filter([
                'database.sql',
                is_file("{$work}/{$base}/env/.env") ? 'env/.env' : null,
                is_dir("{$work}/{$base}/keys") ? 'keys/' : null,
            ])),
        ], JSON_PRETTY_PRINT));

        exec('tar -czf ' . escapeshellarg("{$dir}/{$name}") . ' -C ' . escapeshellarg($work) . ' ' . escapeshellarg($base) . ' 2>&1', $err, $rc);
        if ($rc !== 0) {
            @unlink("{$dir}/{$name}");
            throw new RuntimeException('creating the archive failed');
        }
        chmod("{$dir}/{$name}", 0600);
        sysbackup_prune($dir);
        return ['ok' => true, 'name' => $name];
    } catch (Throwable $e) {
        return ['ok' => false, 'error' => $e->getMessage()];
    } finally {
        if ($defaults !== null) {
            @unlink($defaults);
        }
        sysbackup_rmtree($work);
        umask($old);
    }
}

/** Keep the newest SYSBACKUP_KEEP backups. @return string[] deleted names */
function sysbackup_prune(string $dir): array
{
    $files = array_values(array_filter(glob("{$dir}/" . SYSBACKUP_PREFIX . '*') ?: [], fn($f) => sysbackup_valid_name(basename($f))));
    usort($files, fn($a, $b) => filemtime($b) <=> filemtime($a) ?: strcmp($b, $a));
    $gone = [];
    foreach (array_slice($files, SYSBACKUP_KEEP) as $f) {
        if (@unlink($f)) {
            $gone[] = basename($f);
        }
    }
    return $gone;
}

/** @return array<int,array{filename:string,size:int,date:string,mtime:int}> newest first */
function sysbackup_list(): array
{
    $out = [];
    foreach (glob(sysbackup_dir() . '/' . SYSBACKUP_PREFIX . '*') ?: [] as $f) {
        if (sysbackup_valid_name(basename($f))) {
            $out[] = ['filename' => basename($f), 'size' => (int)filesize($f), 'date' => date('Y-m-d H:i:s', (int)filemtime($f)), 'mtime' => (int)filemtime($f)];
        }
    }
    usort($out, fn($a, $b) => $b['mtime'] <=> $a['mtime'] ?: strcmp($b['filename'], $a['filename']));
    return $out;
}

/**
 * The one archive member restore reads: <top>/database.sql, where <top> is a
 * single opnmgr_backup_* directory. Anything else (absolute paths, "..",
 * several candidates) refuses the archive.
 */
function sysbackup_database_member(string $archive): ?string
{
    $list = [];
    exec('tar -tzf ' . escapeshellarg($archive) . ' 2>/dev/null', $list, $rc);
    if ($rc !== 0) {
        return null;
    }
    $found = [];
    foreach ($list as $m) {
        if (preg_match('#^(?:\./)?opnmgr_backup_[0-9_-]+/database\.sql$#', $m)) {
            $found[] = $m;
        }
    }
    return count($found) === 1 ? $found[0] : null;
}

/**
 * Replace the database with the archive's database.sql.
 * @param array{host:string,user:string,pass:string,name:string} $db
 * @return array{ok:bool,error?:string,auth_notes?:string[]}
 */
function sysbackup_restore_database(string $archive, array $db): array
{
    $member = sysbackup_database_member($archive);
    if ($member === null) {
        return ['ok' => false, 'error' => 'not an OPNManager backup: expected exactly one opnmgr_backup_*/database.sql'];
    }
    // A restore must not weaken agent authentication behind the operator's
    // back (3.85.0): remember what is in force, compare afterwards.
    require_once __DIR__ . '/agent_auth_policy.php';
    $authBefore = null;
    try {
        $authBefore = agent_auth_snapshot();
    } catch (Throwable $e) {
        error_log('OPNMGR: could not snapshot agent auth before restore: ' . $e->getMessage());
    }
    $defaults = sysbackup_defaults_file($db['host'], $db['user'], $db['pass']);
    try {
        $cmd = 'set -o pipefail; tar -xzOf ' . escapeshellarg($archive) . ' ' . escapeshellarg($member)
            . " | sed -E 's/DEFINER=`[^`]+`@`[^`]+`//g'"
            . ' | mysql --defaults-extra-file=' . escapeshellarg($defaults) . ' ' . escapeshellarg($db['name']);
        $err = [];
        exec('bash -c ' . escapeshellarg($cmd) . ' 2>&1', $err, $rc);
        if ($rc !== 0) {
            return ['ok' => false, 'error' => 'database import failed: ' . implode(' ', array_slice($err, 0, 3))];
        }
        $notes = [];
        if ($authBefore !== null) {
            try {
                $actor = function_exists('audit_actor_name') ? (string)audit_actor_name() : (string)($_SESSION['username'] ?? 'system restore');
                $notes = agent_auth_guard_after_restore($authBefore, $actor !== '' ? $actor : 'system restore');
            } catch (Throwable $e) {
                error_log('OPNMGR: agent auth restore guard failed: ' . $e->getMessage());
                $notes[] = 'Agent authentication could not be checked after the restore; review it on Agent authentication.';
            }
        }
        return ['ok' => true, 'auth_notes' => $notes];
    } finally {
        @unlink($defaults);
    }
}

/** Name of the user this process runs as, for error messages. */
function sysbackup_process_user(): string
{
    if (function_exists('posix_geteuid') && function_exists('posix_getpwuid')) {
        $pw = posix_getpwuid(posix_geteuid());
        if (is_array($pw) && isset($pw['name'])) {
            return (string)$pw['name'];
        }
    }
    return 'the web server user';
}

/** Shell steps for the files a restore deliberately leaves alone. */
function sysbackup_manual_restore_steps(string $archiveName, string $appRoot): string
{
    $a = sysbackup_dir() . '/' . $archiveName;
    $keys = sysbackup_keys_dir($appRoot) ?? ($appRoot . '/keys');
    return implode("\n", [
        '# Restore .env and firewall SSH keys from this backup (run as root):',
        'tmp=$(mktemp -d) && tar -xzf ' . escapeshellarg($a) . ' -C "$tmp"',
        'cp "$tmp"/opnmgr_backup_*/env/.env ' . escapeshellarg($appRoot . '/.env') . ' && chmod 640 ' . escapeshellarg($appRoot . '/.env'),
        'cp -a "$tmp"/opnmgr_backup_*/keys/. ' . escapeshellarg($keys . '/') . ' && chmod 600 ' . escapeshellarg($keys) . '/id_firewall_*',
        'rm -rf "$tmp"',
    ]);
}
