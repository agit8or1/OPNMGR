<?php
/**
 * scripts/install.sh with a real database (install.installer).
 *
 *   DB_NAME=opnsense_fw_test_install php tests/installer_db_test.php     (run as a normal user; needs sudo mysql or
 *   OPNMGR_TEST_MYSQL, as in CI)
 *
 * tests/installer_test.php runs the installer on a simulated host where mysql, migrate.php and create_admin.php are
 * recorded stand-ins. This suite runs the same sandboxed installer (OPNMGR_INSTALL_SANDBOX, the stand-ins in
 * tests/lib/installer_stubs.php) against a real MariaDB/MySQL server, in a database it creates and drops itself: its
 * own DB_NAME, which must be opnsense_fw_test_install (never the shared test database, which is also what the coverage
 * runner requires of a suite that drops a database):
 *   - the installer's own SQL goes to the real server: its probes, the retargeted database/schema.sql and the GRANT
 *     with its exact privilege list;
 *   - the real scripts/migrate.php and scripts/create_admin.php run from the installed tree, against that database.
 * What stays simulated: CREATE USER / ALTER USER are recorded, not run (no account is created on the server), and the
 * GRANT is applied to the account the suite itself connects with instead of the installer's new one (skipped when that
 * account is root, as in CI), so the installed PHP scripts connect with the suite's credentials (DB_HOST, DB_USER,
 * DB_PASS exported to them; the generated .env is otherwise used as written). The stand-in for `mysql` refuses any SQL
 * naming the production database. Packages, services, accounts and every system path remain simulated, so this is
 * not validation on a real host.
 */

require_once __DIR__ . '/bootstrap.php';
require_once TEST_ROOT . '/config.php';   // DB_HOST, DB_USER, DB_PASS; no connection (the database does not exist yet)

$root = TEST_ROOT;
if (function_exists('posix_geteuid') && posix_geteuid() === 0) { echo "skip: run as a non-root user\n"; exit(0); }

const IDB_NAME = 'opnsense_fw_test_install';
if (getenv('DB_NAME') !== IDB_NAME || DB_NAME !== IDB_NAME) {
    fwrite(STDERR, 'Run with DB_NAME=' . IDB_NAME . " (this suite creates and drops that database).\n");
    exit(2);
}
$realMysql = getenv('OPNMGR_TEST_MYSQL') ?: 'sudo -n mysql';
// The stand-ins run with the sandbox's bin directory first on PATH, where `mysql` is the stand-in itself: name the real
// client by its absolute path (CI's OPNMGR_TEST_MYSQL is a bare `mysql`).
$words = preg_split('/\s+/', trim($realMysql));
if ($words[0] !== '' && !str_contains($words[0], '/')) {
    $abs = trim((string)shell_exec('command -v ' . escapeshellarg($words[0]) . ' 2>/dev/null'));
    if ($abs !== '') { $words[0] = $abs; }
}
$realMysql = implode(' ', $words);
$mysqlRoot = function (string $sql) use ($realMysql): array {
    $p = proc_open($realMysql . ' -u root -N -B', [0 => ['pipe', 'r'], 1 => ['pipe', 'w'], 2 => ['pipe', 'w']], $pipes);
    fwrite($pipes[0], $sql);
    fclose($pipes[0]);
    $out = (string)stream_get_contents($pipes[1]);
    $err = (string)stream_get_contents($pipes[2]);
    fclose($pipes[1]);
    fclose($pipes[2]);
    return ['rc' => proc_close($p), 'out' => trim($out), 'err' => trim($err)];
};
$suiteUser = (string)DB_USER;
$grantToSuite = $suiteUser !== 'root';

$work = sys_get_temp_dir() . '/opnmgr-installer-db-' . bin2hex(random_bytes(4));
register_shutdown_function(function () use ($work, $mysqlRoot, $suiteUser, $grantToSuite) {
    $mysqlRoot('DROP DATABASE IF EXISTS `' . IDB_NAME . '`;');
    if ($grantToSuite) {
        $mysqlRoot("REVOKE ALL PRIVILEGES ON `" . IDB_NAME . "`.* FROM '{$suiteUser}'@'localhost';");
    }
    if (getenv('KEEP_INSTALLER_SANDBOX') !== '1') { exec('rm -rf ' . escapeshellarg($work)); }
});
$r = $mysqlRoot('DROP DATABASE IF EXISTS `' . IDB_NAME . '`; SELECT 1;');
T::ok($r['rc'] === 0 && $r['out'] === '1', 'the database server is reachable as root and ' . IDB_NAME . ' starts absent');

// --- the sandbox: a copy of the checkout and the host stand-ins --------------------------------------------------------
function idb_sh(string $cmd, ?string $cwd = null): array {
    exec(($cwd ? 'cd ' . escapeshellarg($cwd) . ' && ' : '') . $cmd . ' 2>&1', $out, $rc);
    return ['rc' => $rc, 'out' => implode("\n", $out)];
}
$srcDir = "{$work}/src";
$sb = "{$work}/root";
$bin = "{$work}/bin";
$state = "{$work}/state";
foreach ([$srcDir, "{$sb}/etc", $bin, "{$state}/schema_loads", "{$work}/home"] as $d) { mkdir($d, 0700, true); }
$r = idb_sh('git ls-files -co --exclude-standard -z | rsync -a --from0 --files-from=- ./ ' . escapeshellarg($srcDir . '/'), $root);
T::ok($r['rc'] === 0, 'checkout copied');
if (is_file("{$root}/vendor/autoload.php")) {
    idb_sh('cp -a ' . escapeshellarg("{$root}/vendor") . ' ' . escapeshellarg("{$srcDir}/vendor"));
} else {
    mkdir("{$srcDir}/vendor", 0755);
    file_put_contents("{$srcDir}/vendor/autoload.php", "<?php\n");
}
$git = 'git -c user.name=installer-test -c user.email=installer-test@example.invalid -c commit.gpgsign=false';
T::ok(idb_sh("git init -q && {$git} add -A && {$git} commit -q -m checkout", $srcDir)['rc'] === 0, 'the copy is a git checkout');
file_put_contents("{$sb}/etc/os-release", "NAME=\"Ubuntu\"\nID=ubuntu\nVERSION_ID=\"22.04\"\n");

$stubs = require __DIR__ . '/lib/installer_stubs.php';
// mysql: record what the installer sent, refuse anything naming production, keep account statements out, and send the
// rest to the real server as root. The GRANT goes to the suite's own account (see the header).
$stubs['mysql'] = 'sql=$(cat); { printf "%s\n" "-- mysql $*"; printf "%s\n" "$sql"; } >> "$STUB_STATE/mysql.stdin"
case "$sql" in *"CREATE DATABASE IF NOT EXISTS"*) touch "$STUB_STATE/schema_loads/$(date +%s%N)" ;; esac
if printf "%s" "$sql" | grep -q "\`opnsense_fw\`\|TABLE_SCHEMA=.opnsense_fw.;"; then echo "stand-in: refusing SQL for the production database" >&2; exit 1; fi
fwd=$(printf "%s\n" "$sql" | grep -v -E "^(CREATE USER|ALTER USER) " || true)
if printf "%s" "$fwd" | grep -q "^GRANT "; then
  if [ -n "$IDB_GRANT_USER" ]; then fwd=$(printf "%s\n" "$fwd" | sed -E "s/^(GRANT .* TO )\x27[^\x27]+\x27@\x27localhost\x27;$/\1\x27$IDB_GRANT_USER\x27@\x27localhost\x27;/"); printf "%s\n" "$fwd" | grep "^GRANT " >> "$STUB_STATE/grants.applied"
  else fwd=$(printf "%s\n" "$fwd" | grep -v "^GRANT " || true); fi
fi
[ -n "$(printf "%s" "$fwd" | tr -d "[:space:]")" ] || exit 0
printf "%s\n" "$fwd" | HOME="$REAL_HOME" $REAL_MYSQL "$@"';
// php: the installed scripts connect with the suite's credentials; everything else about them is real.
$stubs['php'] = 'export DB_HOST="$REAL_DB_HOST" DB_USER="$REAL_DB_USER" DB_PASS="$REAL_DB_PASS" DB_NAME="' . IDB_NAME . '"
exec "$REAL_PHP" "$@"';
foreach ($stubs as $name => $body) {
    file_put_contents("{$bin}/{$name}", "#!/bin/bash\nprintf '%s\\n' \"{$name} \$*\" >> \"\$STUB_LOG\"\n{$body}\n");
    chmod("{$bin}/{$name}", 0755);
}

function idb_install(array $args): array {
    global $work, $sb, $bin, $state, $srcDir, $realMysql, $grantToSuite, $suiteUser;
    $env = ['PATH' => "{$bin}:/usr/bin:/bin", 'HOME' => "{$work}/home", 'LANG' => 'C.UTF-8', 'TMPDIR' => sys_get_temp_dir(),
            'OPNMGR_INSTALL_SANDBOX' => $sb, 'STUB_STATE' => $state, 'STUB_LOG' => "{$work}/calls.log", 'REAL_PHP' => PHP_BINARY,
            'OPNMGR_PHPSEC_MODULES' => 'pdo_mysql,dom,simplexml,xmlwriter,gd,curl,mbstring,sodium,openssl,json,zlib,ctype,intl',
            'REAL_MYSQL' => $realMysql, 'REAL_HOME' => (string)getenv('HOME'), 'IDB_GRANT_USER' => $grantToSuite ? $suiteUser : '',
            'REAL_DB_HOST' => (string)DB_HOST, 'REAL_DB_USER' => (string)DB_USER, 'REAL_DB_PASS' => (string)DB_PASS];
    // Under scripts/ci/coverage.php the installer's PHP processes (migrate.php, create_admin.php, ...) are measured too.
    foreach (['PHP_INI_SCAN_DIR', 'OPNMGR_COVERAGE_DIR'] as $k) {
        if (getenv($k) !== false) { $env[$k] = (string)getenv($k); }
    }
    // The suite's database password reaches the stand-ins through the environment, never a command line.
    $p = proc_open(array_merge(['bash', "{$srcDir}/scripts/install.sh"], $args),
        [0 => ['file', '/dev/null', 'r'], 1 => ['pipe', 'w'], 2 => ['redirect', 1]], $pipes, null, $env);
    $out = (string)stream_get_contents($pipes[1]);
    fclose($pipes[1]);
    return ['rc' => proc_close($p), 'out' => $out];
}
$pdo = function (): PDO {
    return new PDO(sprintf('mysql:host=%s;dbname=%s;charset=utf8mb4', DB_HOST, IDB_NAME), DB_USER, DB_PASS,
        [PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION, PDO::ATTR_DEFAULT_FETCH_MODE => PDO::FETCH_ASSOC]);
};
$common = ['--non-interactive', '--hostname', 'manager.example.test', '--admin-email', 'ops@example.test',
           '--db-name', IDB_NAME, '--db-user', 'opnmgr_inst_test', '--agent-source', 'skip'];
$T = "{$sb}/var/www/opnsense";

// ======================================================================================================================
T::group('A fresh install creates and fills a real database');
$r = idb_install($common);
$out1 = $r['out'];
T::eq(0, $r['rc'], 'the installer exits 0' . ($r['rc'] === 0 ? '' : "\n" . substr($out1, -2500)));
T::ok(str_contains($out1, 'loading database/schema.sql into ' . IDB_NAME), 'it found no schema and loaded database/schema.sql');
$db = null;
try { $db = $pdo(); } catch (Throwable $e) { T::ok(false, 'connect to ' . IDB_NAME . ': ' . $e->getMessage()); }
if ($db === null) { exit(T::summary()); }
$tables = $db->query("SELECT TABLE_NAME FROM information_schema.TABLES WHERE TABLE_SCHEMA = '" . IDB_NAME . "'")->fetchAll(PDO::FETCH_COLUMN);
foreach (['users', 'firewalls', 'settings', 'schema_migrations', 'alert_incidents', 'audit_log'] as $t) {
    T::ok(in_array($t, $tables, true), "table {$t} exists");
}
$migrationFiles = count(glob("{$root}/database/migrations/*.sql") ?: []);
$applied = (int)$db->query('SELECT COUNT(*) FROM schema_migrations')->fetchColumn();
T::eq($migrationFiles, $applied, 'every migration in database/migrations is recorded as applied');
T::ok((bool)preg_match('/Database is up to date \(\d+ migrations applied\)/', $out1), 'the real migrate.php ran and found nothing pending on the fresh schema');
$q = fn(string $name) => $db->query("SELECT value FROM settings WHERE name = " . $db->quote($name))->fetchColumn();
T::ok($q('raw_command_enabled') === '0' && $q('require_mfa_for_admins') === '1' && $q('agent_auth_mode') === 'require_signed',
    'the secure defaults are stored (raw shell off, MFA for administrators, signed agents)');

preg_match('/Password:\s+(\S+)/', $out1, $pm);
$adminPw = $pm[1] ?? '';
$admins = $db->query("SELECT username, email, role, password FROM users WHERE role = 'admin'")->fetchAll();
T::eq(1, count($admins), 'the real create_admin.php made exactly one administrator');
T::ok(($admins[0]['username'] ?? '') === 'admin' && ($admins[0]['email'] ?? '') === 'ops@example.test', 'named admin, with the --admin-email address');
T::ok($adminPw !== '' && password_verify($adminPw, (string)($admins[0]['password'] ?? '')), 'the printed one-time password is the stored password (hashed)');
T::ok(!str_contains((string)($admins[0]['password'] ?? ''), $adminPw), 'it is not stored in clear');
$calls = (string)@file_get_contents("{$work}/calls.log");
T::ok($adminPw !== '' && !str_contains($calls, $adminPw) && !str_contains($calls, (string)DB_PASS), 'neither the administrator password nor the database password was on any command line');

$sql = (string)@file_get_contents("{$state}/mysql.stdin");
preg_match('/^GRANT (.*) ON (\S+) TO \'opnmgr_inst_test\'@\'localhost\';$/m', $sql, $gm);
T::eq('`' . IDB_NAME . '`.*', $gm[2] ?? null, "the installer's grant covers its database only");
if ($grantToSuite) {
    $applied = (string)@file_get_contents("{$state}/grants.applied");
    $shown = $mysqlRoot("SHOW GRANTS FOR '{$suiteUser}'@'localhost';")['out'];
    $ok = str_contains($applied, 'ON `' . IDB_NAME . "`.* TO '{$suiteUser}'@'localhost';")
        && (bool)preg_match('/GRANT SELECT, INSERT, UPDATE, DELETE, CREATE, DROP, REFERENCES, INDEX, ALTER, CREATE TEMPORARY TABLES, LOCK TABLES, EXECUTE, CREATE VIEW, SHOW VIEW, CREATE ROUTINE, ALTER ROUTINE, TRIGGER ON `' . IDB_NAME . '`/', $shown);
    T::ok($ok, 'the real server accepted the grant with exactly its privilege list' . ($ok ? '' : "\n" . $shown));
} else {
    echo "  note  the suite connects as root (CI): the installer's GRANT is recorded, not applied\n";
}
$env = [];
foreach (preg_split('/\R/', (string)@file_get_contents("{$T}/.env")) as $line) {
    if (preg_match('/^([A-Z0-9_]+)=(.*)$/', $line, $m)) { $env[$m[1]] = $m[2]; }
}
T::ok(($env['DB_NAME'] ?? '') === IDB_NAME && ($env['DB_USER'] ?? '') === 'opnmgr_inst_test' && ($env['DB_HOST'] ?? '') === 'localhost',
    'the installed .env names the database and account it was given');

// ======================================================================================================================
T::group('A second run against the same database keeps everything');
$db->exec("INSERT INTO firewalls (hostname, ip_address, hardware_id, status) VALUES ('fw-keep.example.com', '198.51.100.9', 'idb-keep', 'online')");
$loads = count(glob("{$state}/schema_loads/*") ?: []);
$r = idb_install($common);
$out2 = $r['out'];
T::eq(0, $r['rc'], 'the installer exits 0 again' . ($r['rc'] === 0 ? '' : "\n" . substr($out2, -2500)));
T::ok(str_contains($out2, 'database ' . IDB_NAME . ' has the schema: kept as is'), 'it sees the existing schema in the real database');
T::eq($loads, count(glob("{$state}/schema_loads/*") ?: []), 'and does not load schema.sql again');
T::ok(str_contains($out2, 'an administrator exists: none created') && !str_contains($out2, 'Password:'), 'it counts the real administrator and creates none');
T::eq(1, (int)$db->query("SELECT COUNT(*) FROM users WHERE role = 'admin'")->fetchColumn(), 'still one administrator');
T::eq(1, (int)$db->query("SELECT COUNT(*) FROM firewalls WHERE hardware_id = 'idb-keep'")->fetchColumn(), 'data written after the first run survives');
T::eq($migrationFiles, (int)$db->query('SELECT COUNT(*) FROM schema_migrations')->fetchColumn(), 'migrations still all applied, none twice');
T::ok(!preg_match('/\bDROP\s+(DATABASE|SCHEMA|USER)\b/i', (string)@file_get_contents("{$state}/mysql.stdin")), 'the installer never dropped a database or an account');

// ======================================================================================================================
T::group('The stand-in never reaches the production database');
$probe = proc_open(["{$bin}/mysql", '-u', 'root'], [0 => ['pipe', 'r'], 1 => ['pipe', 'w'], 2 => ['pipe', 'w']], $pipes, null,
    ['STUB_STATE' => $state, 'STUB_LOG' => "{$work}/probe.log", 'REAL_MYSQL' => 'false', 'REAL_HOME' => '/nonexistent', 'IDB_GRANT_USER' => '',
     'PATH' => '/usr/bin:/bin']);
fwrite($pipes[0], "USE `opnsense_fw`;\nSELECT 1;\n");
fclose($pipes[0]);
stream_get_contents($pipes[1]);
$err = (string)stream_get_contents($pipes[2]);
fclose($pipes[1]);
fclose($pipes[2]);
T::ok(proc_close($probe) === 1 && str_contains($err, 'refusing SQL for the production database'), 'SQL naming `opnsense_fw` is refused by the stand-in');

exit(T::summary());
