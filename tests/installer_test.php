<?php
/**
 * scripts/install.sh, the one-command manager installer (install.installer).
 *
 *   php tests/installer_test.php            (no database; run as a normal user)
 *   OPNMGR_SHELLCHECK=/path/to/shellcheck php tests/installer_test.php
 *
 * What is real here: the installer itself, bash, rsync, git, openssl, and PHP for
 * the project's own scripts (generate_master_key.php, sign_release.php,
 * stage_agent_package.php --build-local, which build and sign for real inside the
 * sandbox). What is simulated: the host. OPNMGR_INSTALL_SANDBOX puts every system
 * path under a temporary directory, and recording stand-ins on PATH replace apt-get,
 * dpkg-query, systemctl, mysql, nginx, visudo (the real one checks the sudoers
 * syntax when present), chown, runuser, useradd and getent. migrate.php and
 * create_admin.php need a database and are recorded, not run.
 *
 * It has never been run on a real fresh Ubuntu host; this suite is not validation.
 *
 * Covers: ShellCheck (when available) and bash -n; --dry-run changes nothing and
 * prints the plan; a full run (modes, ownership calls, .env keys against what the
 * code reads, database grants, nginx site, sudoers, cron, wrappers, agent package
 * and signed manifest); no secret on any command line; a second run regenerates no
 * secret, does not reload the schema or recreate the administrator, never drops a
 * database, keeps runtime data and deploys a code change; argument refusals.
 */

$root = dirname(__DIR__);
$passed = 0; $failed = 0;
function check(string $what, bool $ok, string $detail = ''): void {
    global $passed, $failed;
    if ($ok) { $passed++; echo "  ok    {$what}\n"; return; }
    $failed++;
    echo "  FAIL  {$what}" . ($detail !== '' ? "\n        " . str_replace("\n", "\n        ", substr($detail, -1500)) : '') . "\n";
}
function group(string $g): void { echo "\n{$g}\n"; }
if (function_exists('posix_geteuid') && posix_geteuid() === 0) { echo "skip: run as a non-root user\n"; exit(0); }

$installer = $root . '/scripts/install.sh';
$work = sys_get_temp_dir() . '/opnmgr-installer-' . bin2hex(random_bytes(4));
register_shutdown_function(function () use ($work) {
    if (getenv('KEEP_INSTALLER_SANDBOX') !== '1') { exec('rm -rf ' . escapeshellarg($work)); }
    else { echo "sandbox kept: {$work}\n"; }
});

function inst_sh(string $cmd, ?string $cwd = null): array {
    exec(($cwd ? 'cd ' . escapeshellarg($cwd) . ' && ' : '') . $cmd . ' 2>&1', $out, $rc);
    return ['rc' => $rc, 'out' => implode("\n", $out)];
}

// ===========================================================================
group('1. Static checks');

$r = inst_sh('bash -n ' . escapeshellarg($installer));
check('bash -n parses the installer', $r['rc'] === 0, $r['out']);
check('the installer is executable', is_executable($installer));
$tracked = inst_sh('git ls-files --error-unmatch scripts/install.sh', $root);
check('it is tracked, so the CI ShellCheck gate (scripts/ci/shellcheck_gate.php) checks it', $tracked['rc'] === 0, $tracked['out']);

$sc = getenv('OPNMGR_SHELLCHECK') ?: trim((string)shell_exec('command -v shellcheck 2>/dev/null'));
if ($sc !== '' && is_executable($sc)) {
    $r = inst_sh(escapeshellarg($sc) . ' -S style ' . escapeshellarg($installer));
    check('ShellCheck reports nothing, at every severity including style', $r['rc'] === 0, $r['out']);
} else {
    echo "  note  ShellCheck not available here (set OPNMGR_SHELLCHECK); the CI ShellCheck job gates it\n";
}
$src = (string)file_get_contents($installer);
check('it never pipes a download into a shell', !preg_match('/(curl|wget|fetch)[^\n|]*\|\s*(sudo\s+)?(ba|z|da)?sh\b/', $src));
check('no curl or wget call of its own (network is apt, and certbot/composer/agent release only on request)',
      !preg_match('/^\s*[^#\n]*\b(curl|wget)\s+-/m', $src));
check('the administrator password is refused as an argument', str_contains($src, '--admin-password*) die'));

// ===========================================================================
group('2. Sandbox: a copy of the checkout and recording stand-ins for the host');

$srcDir = "{$work}/src";
$sb = "{$work}/root";
$bin = "{$work}/bin";
$state = "{$work}/state";
foreach ([$srcDir, "{$sb}/etc", $bin, $state, "{$work}/home"] as $d) { mkdir($d, 0700, true); }
$r = inst_sh('git ls-files -co --exclude-standard -z | rsync -a --from0 --files-from=- ./ ' . escapeshellarg($srcDir . '/'), $root);
check('checkout copied (tracked and new files, as a clone would have them)', $r['rc'] === 0, $r['out']);
if (is_file("{$root}/vendor/autoload.php")) {
    inst_sh('cp -a ' . escapeshellarg("{$root}/vendor") . ' ' . escapeshellarg("{$srcDir}/vendor"));
} else {
    // Composer dependencies are not needed by the scripts this suite runs for real.
    mkdir("{$srcDir}/vendor", 0755);
    file_put_contents("{$srcDir}/vendor/autoload.php", "<?php\n");
}
// A local file that must never reach the installation, and a developer .env.
file_put_contents("{$srcDir}/.env", "DB_PASS=developer-secret-not-for-install\n");
mkdir("{$srcDir}/backups", 0700);
file_put_contents("{$srcDir}/backups/config-1.xml", "<opnsense/>");
$git = 'git -c user.name=installer-test -c user.email=installer-test@example.invalid -c commit.gpgsign=false';
$r = inst_sh("git init -q && {$git} add -A && {$git} commit -q -m checkout", $srcDir);
check('the copy is a git checkout', $r['rc'] === 0, $r['out']);

file_put_contents("{$sb}/etc/os-release", "NAME=\"Ubuntu\"\nID=ubuntu\nVERSION_ID=\"22.04\"\n");

$stubs = [
    // Every stand-in appends "<name> <args>" to the call log: argv is what a process list shows.
    'apt-get'    => '[ -e "$STUB_STATE/apt_fails" ] && exit 100
seen=0; up=0; for a in "$@"; do if [ "$a" = install ]; then seen=1; elif [ "$a" = --only-upgrade ]; then up=1; elif [ "$seen" = 1 ]; then case "$a" in -*|Dpkg::*) ;; *) touch "$STUB_STATE/pkg_$a"; case "$a" in php*-cli) touch "$STUB_STATE/pkg_${a%-cli}-common" ;; esac ;; esac; fi; done
[ "$up" = 1 ] && [ -e "$STUB_STATE/php_candidate" ] && ! [ -e "$STUB_STATE/upgrade_noop" ] && cp "$STUB_STATE/php_candidate" "$STUB_STATE/php_rev"; exit 0',
    // dpkg-query -W [-f FORMAT] PATTERN...: installed packages are the pkg_* files; PHP packages carry the revision in
    // php_rev (a patched Ubuntu revision unless a test says otherwise); held_<pkg> marks a hold.
    'dpkg-query' => 'fmt=\'${Package}\t${Version}\n\'; pats=()
while [ $# -gt 0 ]; do case "$1" in -W) ;; -f) fmt=$2; shift ;; -f=*) fmt=${1#-f=} ;; -f*) fmt=${1#-f} ;; *) pats+=("$1") ;; esac; shift; done
rev=$(cat "$STUB_STATE/php_rev" 2>/dev/null || echo 8.1.2-1ubuntu2.30)
for f in "$STUB_STATE"/pkg_*; do [ -e "$f" ] || continue; n=${f##*/pkg_}
  for p in "${pats[@]}"; do case "$n" in $p)
    v=1.0; case "$n" in php*) v=$rev ;; esac; st="ii "; [ -e "$STUB_STATE/held_$n" ] && st="hi "
    o=${fmt//\$\{Package\}/$n}; o=${o//\$\{Version\}/$v}; o=${o//\$\{db:Status-Abbrev\}/$st}; o=${o//\$\{Status\}/install ok installed}
    printf "$o"; break ;; esac; done; done; exit 0',
    // apt-cache policy: every PHP package at php_rev, candidate php_candidate (or the same), both from Ubuntu security.
    'apt-cache'  => 'shift; rev=$(cat "$STUB_STATE/php_rev" 2>/dev/null || echo 8.1.2-1ubuntu2.30); cand=$(cat "$STUB_STATE/php_candidate" 2>/dev/null || echo "$rev")
if [ $# -eq 0 ]; then printf " 500 http://security.ubuntu.com/ubuntu jammy-security/main amd64 Packages\n     release v=22.04,o=Ubuntu,a=jammy-security,n=jammy,l=Ubuntu,c=main,b=amd64\n"; exit 0; fi
for n in "$@"; do printf "%s:\n  Installed: %s\n  Candidate: %s\n  Version table:\n" "$n" "$rev" "$cand"
  [ "$cand" != "$rev" ] && printf "     %s 500\n        500 http://security.ubuntu.com/ubuntu jammy-security/main amd64 Packages\n" "$cand"
  printf " *** %s 500\n        500 http://security.ubuntu.com/ubuntu jammy-security/main amd64 Packages\n        100 /var/lib/dpkg/status\n" "$rev"; done',
    'php-fpm8.1' => '[ -e "$STUB_STATE/fpm_config_broken" ] && exit 78; exit 0',
    'systemctl'  => 'exit 0',
    'nginx'      => 'exit 0',
    'certbot'    => 'exit 0',
    'composer'   => 'exit 0',
    'chown'      => 'exit 0',
    'useradd'    => 'touch "$STUB_STATE/user_${*: -1}"',
    'getent'     => '[ "$2" = www-data ] && { echo "www-data:x:33:33::/var/www:/usr/sbin/nologin"; exit 0; }; [ -e "$STUB_STATE/user_$2" ] && { echo "$2:x:999:999::/nonexistent:/usr/sbin/nologin"; exit 0; }; exit 2',
    'runuser'    => 'while [ $# -gt 0 ] && [ "$1" != -- ]; do shift; done; shift; exec "$@"',
    'visudo'     => 'if [ -x /usr/sbin/visudo ]; then exec /usr/sbin/visudo "$@"; fi; exit 0',
    'mysql'      => 'sql=$(cat); { printf "%s\n" "-- mysql $*"; printf "%s\n" "$sql"; } >> "$STUB_STATE/mysql.stdin"
case "$sql" in *"DROP DATABASE"*) touch "$STUB_STATE/dropped" ;; esac
case "$sql" in *"CREATE DATABASE IF NOT EXISTS"*) touch "$STUB_STATE/schema"; touch "$STUB_STATE/schema_loads/$(date +%s%N)" ;; esac
case "$sql" in
  "SELECT 1;") echo 1 ;;
  *information_schema.TABLES*) [ -e "$STUB_STATE/schema" ] && echo 1 || echo 0 ;;
  *"users WHERE role="*) [ -e "$STUB_STATE/admin" ] && echo 1 || echo 0 ;;
esac
exit 0',
    'php'        => 'case "$*" in
  *scripts/migrate.php*) echo "Database is up to date."; exit 0 ;;
  *scripts/create_admin.php*) cat > "$STUB_STATE/create_admin.stdin"; touch "$STUB_STATE/admin"; echo "Created administrator"; exit 0 ;;
esac
exec "$REAL_PHP" "$@"',
];
mkdir("{$state}/schema_loads", 0700);
foreach ($stubs as $name => $body) {
    file_put_contents("{$bin}/{$name}", "#!/bin/bash\nprintf '%s\\n' \"{$name} \$*\" >> \"\$STUB_LOG\"\n{$body}\n");
    chmod("{$bin}/{$name}", 0755);
}

/** Run the installer in the sandbox; returns rc and output. */
function install(array $args, array $env = []): array {
    global $work, $sb, $bin, $state, $srcDir;
    $base = ['PATH' => "{$bin}:/usr/bin:/bin", 'HOME' => "{$work}/home", 'LANG' => 'C.UTF-8', 'TMPDIR' => sys_get_temp_dir(),
             'OPNMGR_INSTALL_SANDBOX' => $sb, 'STUB_STATE' => $state, 'STUB_LOG' => "{$work}/calls.log", 'REAL_PHP' => PHP_BINARY,
             // The simulated host's PHP extensions (the checker would otherwise read this runner's own PHP).
             'OPNMGR_PHPSEC_MODULES' => 'pdo_mysql,dom,simplexml,xmlwriter,gd,curl,mbstring,sodium,openssl,json,zlib,ctype,intl'];
    $cmd = 'env -i';
    foreach (array_merge($base, $env) as $k => $v) { $cmd .= ' ' . $k . '=' . escapeshellarg($v); }
    $cmd .= ' bash ' . escapeshellarg("{$srcDir}/scripts/install.sh") . ' ' . implode(' ', array_map('escapeshellarg', $args)) . ' </dev/null 2>&1';
    exec($cmd, $out, $rc);
    return ['rc' => $rc, 'out' => implode("\n", $out)];
}
function calls(): string { global $work; return (string)@file_get_contents("{$work}/calls.log"); }
function reset_calls(): void { global $work, $state; @unlink("{$work}/calls.log"); @unlink("{$state}/mysql.stdin"); }
function tree(string $dir): array {
    $all = [];
    if (!is_dir($dir)) { return $all; }
    $it = new RecursiveIteratorIterator(new RecursiveDirectoryIterator($dir, FilesystemIterator::SKIP_DOTS), RecursiveIteratorIterator::SELF_FIRST);
    foreach ($it as $f) { $all[substr($f->getPathname(), strlen($dir))] = $f->isFile() ? hash_file('sha256', $f->getPathname()) : 'dir'; }
    ksort($all);
    return $all;
}
function mode(string $path): string { clearstatcache(); return is_link($path) || !file_exists($path) ? '-' : sprintf('%04o', fileperms($path) & 07777); }

$common = ['--non-interactive', '--hostname', 'manager.example.test', '--admin-email', 'ops@example.test'];
$T = "{$sb}/var/www/opnsense";

// ===========================================================================
group('3. --dry-run on a fresh host changes nothing and prints the plan');

$before = tree($sb);
$r = install(array_merge($common, ['--dry-run']));
$out = $r['out'];
check('exit 0', $r['rc'] === 0, $out);
check('says nothing was changed', str_contains($out, 'Dry run complete: nothing was changed'), $out);
check('no file appeared in the sandbox', tree($sb) === $before, implode("\n", array_keys(array_diff_key(tree($sb), $before))));
check('no state-changing command ran (apt-get, useradd, chown, runuser, systemctl, visudo, nginx)',
      !preg_match('/^(apt-get|useradd|chown|runuser|systemctl|visudo|nginx|certbot) /m', calls()), calls());
$sqlDry = (string)@file_get_contents("{$state}/mysql.stdin");
check('the database only received read-only probes', !preg_match('/\b(CREATE|ALTER|GRANT|DROP|INSERT|USE)\b/', $sqlDry), $sqlDry);
check('Ubuntu 22.04 selects PHP 8.1', str_contains($out, 'Ubuntu 22.04, PHP 8.1'), $out);
foreach ([
    'packages: nginx, PHP-FPM, the extensions and MariaDB' => '/installing: nginx php8\.1-fpm php8\.1-cli php8\.1-mysql php8\.1-xml php8\.1-gd php8\.1-curl php8\.1-mbstring php8\.1-intl .*mariadb-server/',
    'apt-get install, non-interactive'          => '/\[dry-run\] env DEBIAN_FRONTEND=noninteractive apt-get install -y/',
    'the owner account'                          => '/\[dry-run\] useradd --system .* opnmgr/',
    'the code copy from the checkout'            => '/rsync -a --delete <tracked files of /',
    '.env, 0640 owner:www-data'                  => '/write \S+\/var\/www\/opnsense\/\.env \(0640 opnmgr:www-data\)/',
    'master key and release signing key'         => '/as opnmgr: php \S+scripts\/generate_master_key\.php\n.*as opnmgr: php \S+scripts\/sign_release\.php --generate-key/',
    'schema load into the new database'          => '/loading database\/schema\.sql into opnsense_fw/',
    'database user with a grant on one database' => '/CREATE USER IF NOT EXISTS \/ ALTER USER \/ GRANT on `opnsense_fw`\.\*/',
    'migrations'                                 => '/as opnmgr: php \S+scripts\/migrate\.php/',
    'the four host wrappers'                     => '/write \S+\/usr\/local\/sbin\/opnmgr-service-wrapper \(0755 root:root\)/',
    'sudoers checked by visudo'                  => '/visudo -cf, then write \S+\/etc\/sudoers\.d\/opnsense-manager \(0440 root:root\)/',
    'in-app update wrapper and its sudoers'      => '/sudoers\.d\/opnmgr-update/',
    'cron jobs in /etc/cron.d'                   => '/write \S+\/etc\/cron\.d\/opnmanager \(0644 root:root\)/',
    'a self-signed certificate'                  => '/\[dry-run\] openssl req -x509 .*CN=manager\.example\.test/',
    'the nginx site'                             => '/write \S+\/etc\/nginx\/sites-available\/opnmanager \(0644 root:root\)/',
    'nginx -t before reload'                     => '/\[dry-run\] nginx -t\n\s+\[dry-run\] systemctl reload nginx/',
    'the first administrator, password on stdin' => '/create administrator \'admin\' with scripts\/create_admin\.php \(password on stdin\)/',
    'agent package built from the checkout'      => '/stage_agent_package\.php --build-local/',
    'manifest signing'                           => '/sign_release\.php --verify, and --publish/',
] as $what => $re) {
    check("plan: {$what}", (bool)preg_match($re, $out), $out);
}
check('no certbot unless asked', !str_contains($out, 'certbot certonly'), $out);

// ===========================================================================
group('4. Full run in the sandbox (non-interactive, generated administrator password)');

reset_calls();
$r = install($common);
$out1 = $r['out'];
check('exit 0', $r['rc'] === 0, $out1);
check('reports the installation', str_contains($out1, 'is installed at https://manager.example.test'), $out1);

$env = [];
foreach (preg_split('/\R/', (string)@file_get_contents("{$T}/.env")) as $line) {
    if (preg_match('/^([A-Z0-9_]+)=(.*)$/', $line, $m)) { $env[$m[1]] = $m[2]; }
}
check('.env is 0640 (owner rw, www-data group r, nobody else)', mode("{$T}/.env") === '0640', mode("{$T}/.env"));
check('.env has exactly the settings the installer manages',
      array_keys($env) === ['DB_HOST', 'DB_NAME', 'DB_USER', 'DB_PASS', 'APP_URL', 'OPNMGR_MASTER_KEY', 'OPNMGR_RELEASE_SIGNING_KEY'],
      implode(',', array_keys($env)));
check('the developer .env was not copied', !str_contains((string)@file_get_contents("{$T}/.env"), 'developer-secret'));
check('DB_PASS is 32 random alphanumerics', (bool)preg_match('/^[A-Za-z0-9]{32}$/', $env['DB_PASS'] ?? ''));
check('OPNMGR_MASTER_KEY is a 32-byte key', strlen((string)base64_decode($env['OPNMGR_MASTER_KEY'] ?? '', true)) === 32);
check('OPNMGR_RELEASE_SIGNING_KEY is an Ed25519 secret key', strlen((string)base64_decode($env['OPNMGR_RELEASE_SIGNING_KEY'] ?? '', true)) === SODIUM_CRYPTO_SIGN_SECRETKEYBYTES);
check('APP_URL comes from --hostname', ($env['APP_URL'] ?? '') === 'https://manager.example.test');
check('DB_NAME/DB_USER defaults', ($env['DB_NAME'] ?? '') === 'opnsense_fw' && ($env['DB_USER'] ?? '') === 'opnsense_user');

// Every key written is one the code reads, and the code's required keys are all written.
$readers = [
    'DB_HOST' => 'config.php', 'DB_NAME' => 'config.php', 'DB_USER' => 'config.php', 'DB_PASS' => 'config.php',
    'APP_URL' => 'inc/server_identity.php', 'OPNMGR_MASTER_KEY' => 'inc/crypto.php',
    'OPNMGR_RELEASE_SIGNING_KEY' => 'inc/release_manifest.php',
];
foreach (array_keys($env) as $k) {
    $file = $readers[$k] ?? null;
    check("{$k} is read by the code" . ($file ? " ({$file})" : ''),
          $file !== null && preg_match('/(env|getenv)\(\s*\'' . $k . '\'|\$_ENV\[\'' . $k . '\'\]/', (string)file_get_contents("{$root}/{$file}")) === 1);
}

// No secret on any command line.
$secrets = array_filter(['DB_PASS' => $env['DB_PASS'] ?? '', 'OPNMGR_MASTER_KEY' => $env['OPNMGR_MASTER_KEY'] ?? '',
                         'OPNMGR_RELEASE_SIGNING_KEY' => $env['OPNMGR_RELEASE_SIGNING_KEY'] ?? '']);
preg_match('/Password:\s+(\S+)/', $out1, $pm);
$adminPw = $pm[1] ?? '';
check('a generated administrator password is printed', strlen($adminPw) === 32, $out1);
if ($adminPw !== '') { $secrets['admin password'] = $adminPw; }
$calls1 = calls();
foreach ($secrets as $name => $value) {
    check("{$name} never appears in a command's arguments", !str_contains($calls1, $value));
}
check('the administrator password is printed exactly once', $adminPw !== '' && substr_count($out1, $adminPw) === 1);
foreach (['DB_PASS', 'OPNMGR_MASTER_KEY', 'OPNMGR_RELEASE_SIGNING_KEY'] as $k) {
    check("{$k} is not printed", !str_contains($out1, $secrets[$k] ?? "\0"));
}
$adminIn = explode("\n", (string)@file_get_contents("{$state}/create_admin.stdin"));
check('create_admin.php got username, email, password and confirmation on stdin',
      array_slice($adminIn, 0, 4) === ['admin', 'ops@example.test', $adminPw, $adminPw]);
check('create_admin.php was given no arguments', (bool)preg_match('/^php \S+scripts\/create_admin\.php$/m', $calls1), $calls1);

// Database.
$sql = (string)@file_get_contents("{$state}/mysql.stdin");
check('schema.sql was loaded into the configured database', str_contains($sql, 'CREATE DATABASE IF NOT EXISTS `opnsense_fw`') && str_contains($sql, 'USE `opnsense_fw`;'));
check('the database user is created with the .env password, on stdin',
      str_contains($sql, "CREATE USER IF NOT EXISTS 'opnsense_user'@'localhost' IDENTIFIED BY '" . ($env['DB_PASS'] ?? '?') . "'"));
preg_match('/^GRANT (.*) ON (\S+) TO \'opnsense_user\'@\'localhost\';$/m', $sql, $gm);
check('the grant covers the one database only', ($gm[2] ?? '') === '`opnsense_fw`.*', $gm[0] ?? $sql);
check('the grant has no ALL, SUPER, FILE, PROCESS or GRANT OPTION',
      isset($gm[1]) && !preg_match('/\b(ALL|SUPER|FILE|PROCESS|GRANT OPTION|RELOAD|SHUTDOWN)\b/', $gm[1] . ' ' . $gm[0]));
check('nothing was dropped', !file_exists("{$state}/dropped"));
check('migrate.php ran as the owner', (bool)preg_match('/^runuser -u opnmgr -- php \S+scripts\/migrate\.php$/m', $calls1), $calls1);

// Code, ownership and modes.
check('the code is in place', is_file("{$T}/index.php") && is_file("{$T}/scripts/install.sh"));
check('vendor/ was copied', is_file("{$T}/vendor/autoload.php"));
check('no .git, no backups from the checkout', !file_exists("{$T}/.git") && !file_exists("{$T}/backups/config-1.xml"));
check('COMMIT records the checkout commit', strlen(trim((string)@file_get_contents("{$T}/COMMIT"))) === 40);
$writable = [];
$it = new RecursiveIteratorIterator(new RecursiveDirectoryIterator($T, FilesystemIterator::SKIP_DOTS), RecursiveIteratorIterator::SELF_FIRST);
foreach ($it as $f) {
    $rel = substr($f->getPathname(), strlen($T) + 1);
    if ($f->isLink() || preg_match('#^(logs|backups|diagnostics|keys|downloads)(/|$)#', $rel)) { continue; }
    if (($f->getPerms() & 0022) !== 0) { $writable[] = $rel; }
}
check('no code file or directory is group or world writable', $writable === [], implode("\n", array_slice($writable, 0, 20)));
check('a plain code file is 0644 and a directory 0755', mode("{$T}/about.php") === '0644' && mode("{$T}/inc") === '0755',
      mode("{$T}/about.php") . ' ' . mode("{$T}/inc"));
check('the code is chowned to the owner account, not www-data', (bool)preg_match('/^chown -h opnmgr:opnmgr /m', $calls1), $calls1);
check('.env is chowned owner:www-data', (bool)preg_match('/^chown opnmgr:www-data \S+\/\.env$/m', $calls1));
foreach ([
    "{$T}/logs" => '2770', "{$T}/backups" => '2770', "{$T}/diagnostics" => '2770', "{$T}/keys" => '0700',
    "{$T}/downloads" => '2775', "{$T}/downloads/plugins" => '2775',
    "{$sb}/etc/opnmgr/keys" => '0700', "{$sb}/var/lib/opnmgr/backups" => '0750', "{$sb}/var/lib/opnmgr/reports" => '0750',
    "{$sb}/var/backups/opnmanager" => '0750', "{$sb}/var/log/opnmgr" => '2775', "{$sb}/etc/opnmgr/known_hosts" => '0640',
    "{$sb}/etc/ssl/opnmgr" => '0700', "{$sb}/etc/ssl/opnmgr/opnmgr.key" => '0600', "{$sb}/etc/ssl/opnmgr/opnmgr.crt" => '0644',
    "{$sb}/usr/local/sbin/opnmgr-nginx-wrapper" => '0755', "{$sb}/usr/local/sbin/opnmgr-certbot-wrapper" => '0755',
    "{$sb}/usr/local/sbin/opnmgr-fail2ban-wrapper" => '0755', "{$sb}/usr/local/sbin/opnmgr-service-wrapper" => '0755',
    "{$sb}/usr/local/sbin/opnmgr-update-wrapper" => '0755',
    "{$sb}/etc/sudoers.d/opnsense-manager" => '0440', "{$sb}/etc/sudoers.d/opnmgr-update" => '0440',
    "{$sb}/etc/cron.d/opnmanager" => '0644', "{$sb}/etc/nginx/sites-available/opnmanager" => '0644',
] as $path => $want) {
    check('mode ' . $want . ' ' . substr($path, strlen($sb)), mode($path) === $want, mode($path));
}
foreach (['opnmgr-nginx-wrapper', 'opnmgr-certbot-wrapper', 'opnmgr-fail2ban-wrapper', 'opnmgr-service-wrapper'] as $w) {
    check("{$w} is the deploy/ copy, unchanged", @hash_file('sha256', "{$sb}/usr/local/sbin/{$w}") === hash_file('sha256', "{$root}/deploy/{$w}"));
}
check('sudoers is the deploy/ copy, unchanged', @hash_file('sha256', "{$sb}/etc/sudoers.d/opnsense-manager") === hash_file('sha256', "{$root}/deploy/sudoers-opnsense-manager"));
check('cron is the deploy/ copy, unchanged', @hash_file('sha256', "{$sb}/etc/cron.d/opnmanager") === hash_file('sha256', "{$root}/deploy/opnmanager.cron"));
check('visudo checked both sudoers files', preg_match_all('/^visudo -cf /m', $calls1) === 2, $calls1);
$upd = (string)@file_get_contents("{$sb}/usr/local/sbin/opnmgr-update-wrapper");
check('the update wrapper names this checkout and accounts, not the maintainer\'s',
      str_contains($upd, 'GIT_DIR="' . $srcDir . '"') && !str_contains($upd, '/home/administrator')
      && str_contains($upd, 'sudo -u ' . (posix_getpwuid(fileowner($srcDir))['name'] ?? '?') . ' git')
      && str_contains($upd, 'chown -R opnmgr:opnmgr') && str_contains($upd, 'chown opnmgr:www-data')
      && !str_contains($upd, 'administrator:'), $upd);
check('the update sudoers rule allows only the wrapper',
      trim((string)preg_replace('/^#.*$/m', '', (string)@file_get_contents("{$sb}/etc/sudoers.d/opnmgr-update"))) === 'www-data ALL=(root) NOPASSWD: /usr/local/sbin/opnmgr-update-wrapper');

// nginx and TLS.
$site = (string)@file_get_contents("{$sb}/etc/nginx/sites-available/opnmanager");
foreach ([
    'server_name manager.example.test;', 'root /var/www/opnsense;', 'listen 443 ssl',
    'ssl_certificate /etc/ssl/opnmgr/opnmgr.crt;', 'ssl_certificate_key /etc/ssl/opnmgr/opnmgr.key;',
    'include /etc/nginx/snippets/opnmgr-hardening.conf;', 'fastcgi_pass unix:/run/php/php8.1-fpm.sock;',
    'return 301 https://$host$request_uri;', 'location ~ \.php$ {',
] as $needle) {
    check("site: {$needle}", str_contains($site, $needle));
}
check('site is enabled', is_link("{$sb}/etc/nginx/sites-enabled/opnmanager") && readlink("{$sb}/etc/nginx/sites-enabled/opnmanager") === '/etc/nginx/sites-available/opnmanager');
check('hardening snippet is the deploy/ copy', @hash_file('sha256', "{$sb}/etc/nginx/snippets/opnmgr-hardening.conf") === hash_file('sha256', "{$root}/deploy/nginx-opnmgr-hardening.conf"));
$connect = (string)@file_get_contents("{$sb}/etc/nginx/snippets/opnmgr-connect.conf");
check('Connect snippet uses this host\'s PHP-FPM socket', str_contains($connect, 'unix:/run/php/php8.1-fpm.sock') && !str_contains($connect, 'php8.3'));
check('nginx -t ran before the reload', (bool)preg_match('/^nginx -t\nsystemctl reload nginx$/m', $calls1), $calls1);
$cert = (string)shell_exec('openssl x509 -noout -subject -in ' . escapeshellarg("{$sb}/etc/ssl/opnmgr/opnmgr.crt") . ' 2>&1');
check('the self-signed certificate names the host', str_contains($cert, 'manager.example.test'), $cert);
check('certbot did not run', !preg_match('/^certbot /m', $calls1));
check('next steps say the self-signed certificate blocks enrolment', str_contains($out1, 'enrolment fails until it is trusted'));

// Agent package and manifest (real build and signature inside the sandbox).
$pkgs = glob("{$T}/downloads/plugins/os-opnmanager-agent-*.tar.gz") ?: [];
check('the agent package was built and staged', count($pkgs) === 1, $out1);
$verify = inst_sh('env -i PATH=/usr/bin:/bin ' . escapeshellarg(PHP_BINARY) . ' ' . escapeshellarg("{$T}/scripts/sign_release.php") . ' --verify');
check('downloads/manifest.json is signed with this installation\'s key and verifies', $verify['rc'] === 0, $verify['out']);
$status = inst_sh('env -i PATH=/usr/bin:/bin ' . escapeshellarg(PHP_BINARY) . ' ' . escapeshellarg("{$T}/scripts/stage_agent_package.php") . ' --status');
check('stage_agent_package.php --status reports ready', $status['rc'] === 0, $status['out']);

// ===========================================================================
group('5. Second run: upgrade and repair, nothing regenerated or destroyed');

$envHash = hash_file('sha256', "{$T}/.env");
$certHash = hash_file('sha256', "{$sb}/etc/ssl/opnmgr/opnmgr.crt");
$manifestHash = hash_file('sha256', "{$T}/downloads/manifest.json");
$schemaLoads = count(glob("{$state}/schema_loads/*") ?: []);
// Runtime data the application wrote, and a code change in the checkout.
file_put_contents("{$T}/logs/app.log", "runtime\n");
file_put_contents("{$T}/keys/id_firewall_1", "key\n");
file_put_contents("{$srcDir}/upgrade_marker.php", "<?php\n");
unlink("{$srcDir}/LICENSE");
inst_sh("{$git} add -A && {$git} commit -q -m upgrade", $srcDir);
reset_calls();
$r = install($common);
$out2 = $r['out'];
$calls2 = calls();
check('exit 0', $r['rc'] === 0, $out2);
check('.env is byte-for-byte unchanged (no secret regenerated)', hash_file('sha256', "{$T}/.env") === $envHash);
check('generate_master_key.php left the key alone', str_contains($out2, 'OPNMGR_MASTER_KEY is already set'), $out2);
check('sign_release.php left the signing key alone', str_contains($out2, 'OPNMGR_RELEASE_SIGNING_KEY is already set'), $out2);
check('the schema was not reloaded', count(glob("{$state}/schema_loads/*") ?: []) === $schemaLoads && str_contains($out2, 'has the schema: kept as is'));
check('nothing was dropped', !file_exists("{$state}/dropped"));
check('the database user keeps the same password', str_contains((string)@file_get_contents("{$state}/mysql.stdin"), "IDENTIFIED BY '" . ($env['DB_PASS'] ?? '?') . "'"));
check('migrations ran again', (bool)preg_match('/scripts\/migrate\.php$/m', $calls2));
check('no administrator created', !preg_match('/^(runuser|php) .*create_admin\.php/m', $calls2) && str_contains($out2, 'an administrator exists'));
check('no password printed', !str_contains($out2, 'Password:'));
check('no missing package installed; only the in-branch PHP security upgrade ran (3.141.0)',
      !preg_match('/^apt-get .*install -y -q --no-install-recommends/m', $calls2) && str_contains($out2, 'packages are installed')
      && (bool)preg_match('/^apt-get install -y -q --only-upgrade .*php8\.1-fpm/m', $calls2), $calls2);
check('no account created', !preg_match('/^useradd /m', $calls2));
check('the certificate was kept', hash_file('sha256', "{$sb}/etc/ssl/opnmgr/opnmgr.crt") === $certHash && !preg_match('/openssl req/', $out2));
check('the nginx site was current, so not rewritten', str_contains($out2, 'nginx site is current') && (glob("{$sb}/etc/nginx/sites-available/opnmanager.bak-*") ?: []) === []);
check('the agent package was not rebuilt', !str_contains($calls2, '--build-local') && str_contains($out2, 'an agent package is staged'));
check('the manifest was not re-signed', hash_file('sha256', "{$T}/downloads/manifest.json") === $manifestHash);
check('runtime logs and keys survived', is_file("{$T}/logs/app.log") && is_file("{$T}/keys/id_firewall_1"));
check('the staged agent package survived the code sync', count(glob("{$T}/downloads/plugins/os-opnmanager-agent-*.tar.gz") ?: []) === 1);
check('the code change was deployed (new file added, removed file removed)', is_file("{$T}/upgrade_marker.php") && !file_exists("{$T}/LICENSE"));
foreach ($secrets as $name => $value) {
    check("{$name} never appears in a command's arguments (second run)", !str_contains($calls2, $value));
}

// A site file the operator edited (no installer marker) is left alone.
$sitePath = "{$sb}/etc/nginx/sites-available/opnmanager";
file_put_contents($sitePath, "# my own site\n");
reset_calls();
$r = install($common);
check('an operator-edited site is not overwritten', $r['rc'] === 0 && file_get_contents($sitePath) === "# my own site\n" && str_contains($r['out'], 'has local edits'), $r['out']);
// Restore the managed file for the dry run below.
file_put_contents($sitePath, $site);

// ===========================================================================
group('6. --dry-run on the installed sandbox');

$before = tree($sb);
reset_calls();
$r = install(array_merge($common, ['--dry-run']));
check('exit 0', $r['rc'] === 0, $r['out']);
check('nothing changed', tree($sb) === $before);
check('it recognises the existing installation', str_contains($r['out'], 'Existing installation found') && str_contains($r['out'], 'an administrator exists'), $r['out']);
check('no state-changing command ran', !preg_match('/^(apt-get|useradd|chown|runuser|systemctl|visudo|nginx) /m', calls()), calls());

// ===========================================================================
group('6b. PHP security on install, upgrade and repair (3.141.0)');

$git = 'git -c user.name=installer-test -c user.email=installer-test@example.invalid -c commit.gpgsign=false';
$php = fn(string $f) => "{$state}/{$f}";
$setRev = function (string $rev, ?string $cand = null) use ($state): void {
    file_put_contents("{$state}/php_rev", $rev);
    if ($cand === null) { @unlink("{$state}/php_candidate"); } else { file_put_contents("{$state}/php_candidate", $cand); }
    foreach (['apt_fails', 'upgrade_noop', 'fpm_config_broken', 'held_php8.1-fpm'] as $f) { @unlink("{$state}/{$f}"); }
};
check('the remediation wrapper is installed root-owned 0755', mode("{$sb}/usr/local/sbin/opnmgr-php-remediate") === '0755'
      && file_get_contents("{$sb}/usr/local/sbin/opnmgr-php-remediate") === file_get_contents("{$srcDir}/deploy/opnmgr-php-remediate"));
check('its policy file exists with automatic remediation off', str_contains((string)@file_get_contents("{$sb}/etc/opnmgr/php-security.conf"), "AUTO_REMEDIATE=no"));
check('the root auto job is in /etc/cron.d', str_contains((string)@file_get_contents("{$sb}/etc/cron.d/opnmanager-php-security"), 'opnmgr-php-remediate --auto'));
check('no sudoers rule lets www-data run it', !str_contains(implode('', array_map('file_get_contents', glob("{$sb}/etc/sudoers.d/*") ?: [])), 'opnmgr-php-remediate'));

// A vulnerable revision with the fixed one published: upgraded, configuration tested, PHP-FPM restarted.
$setRev('8.1.2-1ubuntu2.29', '8.1.2-1ubuntu2.30');
reset_calls();
$r = install($common);
$c = calls();
check('vulnerable PHP: upgraded within the branch and the installation completes', $r['rc'] === 0 && trim((string)file_get_contents($php('php_rev'))) === '8.1.2-1ubuntu2.30', $r['out']);
check('apt-get update, then --only-upgrade of the installed php8.1 packages keeping their configuration',
      (bool)preg_match('/^apt-get update -q\n(.*\n)*apt-get install -y -q --only-upgrade -o Dpkg::Options::=--force-confold -o Dpkg::Options::=--force-confdef php8\.1-/m', $c), $c);
check('php-fpm8.1 -t before PHP-FPM is restarted', (bool)preg_match('/^php-fpm8\.1 -t\n(.*\n)*systemctl restart php8\.1-fpm/m', $c), $c);
check('it reports the vulnerable revision and the fix', str_contains($r['out'], 'is vulnerable: 8.1.2-1ubuntu2.30 or later is required') || str_contains($r['out'], 'includes the required security fixes'), $r['out']);

// Repeated: nothing to upgrade, nothing restarted.
reset_calls();
$r = install($common);
check('idempotent: a second run on patched PHP restarts nothing', $r['rc'] === 0 && !preg_match('/^systemctl restart php/m', calls()), calls());

// The fixed revision is not available: stopped before any code is deployed.
$setRev('8.1.2-1ubuntu2.29', '8.1.2-1ubuntu2.29');
file_put_contents("{$srcDir}/php_gate_marker.php", "<?php\n");
inst_sh("{$git} add -A && {$git} commit -q -m marker", $srcDir);
reset_calls();
$r = install($common);
check('vulnerable PHP without a fix: the installation stops', $r['rc'] !== 0 && str_contains($r['out'], 'could not be installed or verified'), $r['out']);
check('before deploying code or running migrations', !is_file("{$T}/php_gate_marker.php") && !preg_match('/migrate\.php/', calls()), calls());
check('the message gives the exact remediation command', str_contains($r['out'], 'opnmgr-php-remediate') && str_contains($r['out'], "apt-get install --only-upgrade 'php8.1*'"), $r['out']);

// The repositories are unavailable.
$setRev('8.1.2-1ubuntu2.29', '8.1.2-1ubuntu2.30');
touch($php('apt_fails'));
reset_calls();
$r = install($common);
check('apt fails: stopped with the remediation command', $r['rc'] !== 0 && !is_file("{$T}/php_gate_marker.php"), $r['out']);

// Held packages are not upgraded (APT keeps a hold): stopped, and the hold is named.
$setRev('8.1.2-1ubuntu2.29', '8.1.2-1ubuntu2.30');
touch($php('held_php8.1-fpm'));
touch($php('upgrade_noop'));
reset_calls();
$r = install($common);
check('a held vulnerable package stops the installation and is named', $r['rc'] !== 0 && str_contains($r['out'], 'Held packages will not be upgraded: php8.1-fpm'), $r['out']);

// A configuration that does not load: never restarted onto it.
$setRev('8.1.2-1ubuntu2.29', '8.1.2-1ubuntu2.30');
touch($php('fpm_config_broken'));
reset_calls();
$r = install($common);
check('a PHP-FPM configuration that fails php-fpm -t is not restarted', $r['rc'] !== 0 && str_contains($r['out'], 'php-fpm8.1 -t failed') && !preg_match('/^systemctl restart php/m', calls()), $r['out']);

// --skip-packages: no apt, but still verified.
$setRev('8.1.2-1ubuntu2.29');
reset_calls();
$r = install(array_merge($common, ['--skip-packages']));
check('--skip-packages with vulnerable PHP: refused, no apt-get', $r['rc'] !== 0 && str_contains($r['out'], '--skip-packages forbids') && !preg_match('/^apt-get /m', calls()), $r['out']);
$setRev('8.1.2-1ubuntu2.30');
reset_calls();
$r = install(array_merge($common, ['--skip-packages']));
check('--skip-packages with patched PHP: verified and installed, no apt-get', $r['rc'] === 0 && str_contains($r['out'], 'verifying only') && !preg_match('/^apt-get /m', calls()), $r['out']);
check('now the marker commit is deployed', is_file("{$T}/php_gate_marker.php"));

// --dry-run with vulnerable PHP: still changes nothing.
$setRev('8.1.2-1ubuntu2.29', '8.1.2-1ubuntu2.30');
$before = tree($sb);
reset_calls();
$r = install(array_merge($common, ['--dry-run']));
check('--dry-run with vulnerable PHP: exit 0, the upgrade is only printed', $r['rc'] === 0 && str_contains($r['out'], '[dry-run] env DEBIAN_FRONTEND=noninteractive apt-get install -y -q --only-upgrade'), $r['out']);
check('--dry-run changed nothing and ran no apt-get', tree($sb) === $before && !preg_match('/^apt-get /m', calls()) && trim((string)file_get_contents($php('php_rev'))) === '8.1.2-1ubuntu2.29', calls());
file_put_contents("{$sb}/etc/opnmgr/php-security.conf", "AUTO_REMEDIATE=yes\nMAINTENANCE_HOURS=01-02\n");
$setRev('8.1.2-1ubuntu2.30');
$r = install($common);
check('the administrator\'s policy file is kept on a re-run', $r['rc'] === 0 && str_contains((string)file_get_contents("{$sb}/etc/opnmgr/php-security.conf"), 'AUTO_REMEDIATE=yes'), $r['out']);

// ===========================================================================
group('7. Refusals');

$r = install(array_merge($common, ['--dry-run', '--admin-password', 'x']));
check('--admin-password is refused (it would show in a process list)', $r['rc'] !== 0 && str_contains($r['out'], 'never as an argument'), $r['out']);
$r = install(['--non-interactive', '--dry-run', '--hostname', 'bad host;rm']);
check('an invalid host name is refused', $r['rc'] !== 0 && str_contains($r['out'], 'invalid host name'), $r['out']);
$r = install(array_merge($common, ['--dry-run', '--certbot']));
check('--certbot without an email is refused', $r['rc'] !== 0 && str_contains($r['out'], '--certbot-email'), $r['out']);
$r = install(array_merge($common, ['--dry-run', '--owner', 'www-data']));
check('www-data cannot own the code', $r['rc'] !== 0, $r['out']);
$r = install(array_merge($common, ['--dry-run', '--tls-cert', '/etc/ssl/x.pem']));
check('--tls-cert without --tls-key is refused', $r['rc'] !== 0 && str_contains($r['out'], 'go together'), $r['out']);
file_put_contents("{$sb}/etc/os-release", "ID=debian\nVERSION_ID=\"12\"\n");
$r = install(array_merge($common, ['--dry-run']));
check('an unsupported OS is refused', $r['rc'] !== 0 && str_contains($r['out'], 'unsupported OS'), $r['out']);
file_put_contents("{$sb}/etc/os-release", "ID=ubuntu\nVERSION_ID=\"24.04\"\n");
$r = install(array_merge($common, ['--dry-run']));
check('Ubuntu 24.04 selects PHP 8.3', $r['rc'] === 0 && str_contains($r['out'], 'Ubuntu 24.04, PHP 8.3'), $r['out']);

echo "\n" . str_repeat('-', 60) . "\n{$passed} passed, {$failed} failed\n";
exit($failed === 0 ? 0 : 1);
