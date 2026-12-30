<?php
/**
 * OPNManager's own backup and restore (system_backup.php, inc/system_backup.php).
 *
 * Run with: tests/lib/make_test_db.sh && DB_NAME=opnsense_fw_test php tests/system_backup_test.php
 *
 * Before 3.82.0 the restore branch could never run (it tested !isset() on a
 * variable set at the top of the page), the database password was passed on
 * the mysqldump command line, the backup left out .env and keys/, and the
 * restore it would have run copied any configs/* member of an uploaded archive
 * into inc/ - executable PHP in the web root. This suite performs a real
 * backup and restore round trip against the test database.
 */

require_once __DIR__ . '/bootstrap.php';
require_once TEST_ROOT . '/inc/bootstrap_agent.php';
require_once TEST_ROOT . '/inc/system_backup.php';

$tmp = sys_get_temp_dir() . '/opnmgr-sysbackup-test-' . getmypid();
$backups = "{$tmp}/backups";
$app = "{$tmp}/app";
mkdir("{$app}/keys", 0700, true);
file_put_contents("{$app}/.env", "DB_NAME=x\nOPNMGR_MASTER_KEY=test-key\n");
file_put_contents("{$app}/keys/id_firewall_stale", "STALE COPY\n");
// The key directory the application reads (/etc/opnmgr/keys on an install)
// is not under the application root; <root>/keys may be a stale copy.
$keysDir = "{$tmp}/etc-opnmgr-keys";
mkdir($keysDir, 0700, true);
file_put_contents("{$keysDir}/id_firewall_7", "PRIVATE KEY\n");
file_put_contents("{$keysDir}/opnmgr_enrollment", "ENROLMENT KEY\n");
putenv("OPNMGR_KEYS_DIR={$keysDir}");
putenv("OPNMGR_SYSBACKUP_DIR={$backups}");

$db = ['host' => DB_HOST, 'user' => DB_USER, 'pass' => DB_PASS, 'name' => DB_NAME];
$cleanup = function () use ($tmp) {
    try { db()->exec("DELETE FROM settings WHERE `name` = '__sysbackup_probe'"); } catch (Throwable $e) {}
    exec('rm -rf ' . escapeshellarg($tmp));
};
register_shutdown_function($cleanup);

T::group('Credentials stay off the command line');
$cmd = sysbackup_dump_command('/tmp/opt', DB_NAME, '/tmp/out.sql');
T::ok(!str_contains($cmd, ' -p') && ($db['pass'] === '' || !str_contains($cmd, $db['pass'])), 'mysqldump command carries no password');
T::ok(str_contains($cmd, '--defaults-extra-file='), 'credentials come from an option file');
$f = sysbackup_defaults_file('h', 'u', 'p"w\\d');
T::eq('0600', substr(sprintf('%o', fileperms($f)), -4), 'option file is private');
T::ok(str_contains((string)file_get_contents($f), 'password="p\\"w\\\\d"'), 'password is quoted for the option file');
unlink($f);
$page = (string)file_get_contents(TEST_ROOT . '/system_backup.php');
T::ok(!preg_match('/-p%s|-p\'?\s*\.\s*\$/', $page), 'the page builds no -p<password> argument');

T::group('Backup');
db()->exec("DELETE FROM settings WHERE `name` = '__sysbackup_probe'");
db()->exec("INSERT INTO settings (`name`, `value`) VALUES ('__sysbackup_probe', 'before')");
$r = sysbackup_create($app, $db, '9.9.9');
T::ok($r['ok'], 'backup succeeds' . ($r['ok'] ? '' : ': ' . ($r['error'] ?? '')));
$archive = "{$backups}/" . ($r['name'] ?? 'missing');
T::ok(is_file($archive), 'archive written');
T::ok(sysbackup_valid_name($r['name'] ?? ''), 'archive name is one this module accepts');
T::eq('0600', substr(sprintf('%o', @fileperms($archive)), -4), 'archive is private (it holds secrets)');
T::eq('0700', substr(sprintf('%o', @fileperms($backups)), -4), 'backup directory is private');
$list = [];
exec('tar -tzf ' . escapeshellarg($archive), $list);
$joined = implode("\n", $list);
T::ok((bool)preg_match('#opnmgr_backup_[^/]+/database\.sql#', $joined), 'contains database.sql');
T::ok(str_contains($joined, '/env/.env'), 'contains .env (master key and DB credentials)');
T::ok(str_contains($joined, '/keys/id_firewall_7'), 'contains firewall SSH keys');
T::ok(str_contains($joined, '/keys/opnmgr_enrollment'), 'contains the enrolment key');
T::ok(!str_contains($joined, 'id_firewall_stale'), 'keys come from the directory the application reads, not a stale <root>/keys');
$meta = [];
exec('tar -xzOf ' . escapeshellarg($archive) . ' --wildcards ' . escapeshellarg('opnmgr_backup_*/metadata.json'), $meta);
T::eq($keysDir, json_decode(implode("\n", $meta), true)['keys_from'] ?? null, 'metadata records where the keys came from');
T::ok(sysbackup_database_member($archive) !== null, 'restore finds exactly one database member');

T::group('Restore replaces the database');
db()->exec("UPDATE settings SET `value` = 'after' WHERE `name` = '__sysbackup_probe'");
$r2 = sysbackup_restore_database($archive, $db);
T::ok($r2['ok'], 'restore succeeds' . ($r2['ok'] ? '' : ': ' . ($r2['error'] ?? '')));
T::eq('before', db()->query("SELECT `value` FROM settings WHERE `name` = '__sysbackup_probe'")->fetchColumn(), 'row is back to its backed-up value');
// 3.150.0: a restored database starts paused (inc/instance_control.php); the suites after this one need it resumed.
require_once TEST_ROOT . '/inc/instance_control.php';
T::ok(instance_paused(), 'the restored instance is paused until an administrator resumes it');
instance_set_paused(false, 'system_backup_test: resumed after the restore check', 'test');

T::group('Restore refuses anything else and writes no files');
$evil = "{$tmp}/evil";
mkdir("{$evil}/opnmgr_backup_2026-01-01_00-00-00/configs", 0700, true);
file_put_contents("{$evil}/opnmgr_backup_2026-01-01_00-00-00/configs/x.php", '<?php echo "pwned";');
exec('tar -czf ' . escapeshellarg("{$tmp}/no_db.tar.gz") . ' -C ' . escapeshellarg($evil) . ' .');
$r3 = sysbackup_restore_database("{$tmp}/no_db.tar.gz", $db);
T::ok(!$r3['ok'], 'archive without database.sql is refused');
T::ok(!file_exists(TEST_ROOT . '/inc/x.php'), 'no archive member reaches inc/');
mkdir("{$evil}/opnmgr_backup_2026-01-02_00-00-00", 0700, true);
file_put_contents("{$evil}/opnmgr_backup_2026-01-01_00-00-00/database.sql", 'SELECT 1;');
file_put_contents("{$evil}/opnmgr_backup_2026-01-02_00-00-00/database.sql", 'SELECT 1;');
exec('tar -czf ' . escapeshellarg("{$tmp}/two_db.tar.gz") . ' -C ' . escapeshellarg($evil) . ' opnmgr_backup_2026-01-01_00-00-00 opnmgr_backup_2026-01-02_00-00-00');
T::ok(sysbackup_database_member("{$tmp}/two_db.tar.gz") === null, 'archive with two database.sql files is refused');
file_put_contents("{$tmp}/garbage.tar.gz", 'not a tarball');
T::ok(!sysbackup_restore_database("{$tmp}/garbage.tar.gz", $db)['ok'], 'non-archive is refused');
T::ok(!str_contains($page, "/var/www/opnsense/inc/' . \$basename"), 'the page no longer copies archive members into inc/');

T::group('Names and retention');
T::ok(!sysbackup_valid_name('../opnmanager_backup_2026-01-01_00-00-00.tar.gz'), 'path is not a valid name');
T::ok(!sysbackup_valid_name('opnmanager_backup_x.php'), 'arbitrary suffix is not a valid name');
T::ok(sysbackup_valid_name('opnmanager_backup_2026-01-01_00-00-00_upload.tar.gz'), 'stored uploads are valid names');
for ($i = 0; $i < SYSBACKUP_KEEP + 3; $i++) {
    $n = sprintf('%s/%s2025-01-%02d_00-00-00.tar.gz', $backups, SYSBACKUP_PREFIX, $i + 1);
    file_put_contents($n, 'x');
    touch($n, 1700000000 + $i);
}
sysbackup_prune($backups);
T::eq(SYSBACKUP_KEEP, count(sysbackup_list()), 'retention keeps the newest ten');
T::ok(is_file($archive), 'the newest (real) backup survives pruning');

T::group('Key directory');
T::eq($keysDir, sysbackup_keys_dir($app), 'OPNMGR_KEYS_DIR selects the key directory');
putenv('OPNMGR_KEYS_DIR');
if (!is_dir('/etc/opnmgr/keys')) {
    T::eq("{$app}/keys", sysbackup_keys_dir($app), 'without /etc/opnmgr/keys, <root>/keys is used');
}
putenv("OPNMGR_KEYS_DIR={$keysDir}");
if (function_exists('posix_geteuid') && posix_geteuid() !== 0) {
    chmod($keysDir, 0000);
    $bad = sysbackup_create($app, $db, '9.9.9');
    chmod($keysDir, 0700);
    T::ok(!$bad['ok'] && str_contains((string)($bad['error'] ?? ''), 'not readable'), 'an unreadable key directory fails the backup with a clear reason');
}

T::group('Manual steps');
$steps = sysbackup_manual_restore_steps('opnmanager_backup_2026-01-01_00-00-00.tar.gz', '/var/www/opnsense');
T::ok(str_contains($steps, '/env/.env') && str_contains($steps, '/keys/'), 'steps cover .env and keys');
T::ok(str_contains($steps, $keysDir . '/'), 'keys are restored to the directory the application reads');

exit(T::summary());
