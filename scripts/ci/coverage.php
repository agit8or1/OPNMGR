<?php
/**
 * Code coverage for the PHP test suites (CI job "Code coverage"; docs/CODE_ASSURANCE.md, docs/COVERAGE_GAPS.md).
 *
 *   php scripts/ci/coverage.php run    --out=DIR [--job=security-tests] [--suites=tests/a_test.php,...]
 *                                      [--extension=/path/pcov.so] [--summary=FILE] [--gaps=FILE] [--ci=ci.yml]
 *   php scripts/ci/coverage.php report --data=DIR [--suites-file=FILE] [--json=FILE] [--summary=FILE] [--gaps=FILE]
 *   Either command takes --min=PCT (3.135.0): exit 3 when line coverage is below PCT (CI passes the project minimum).
 *
 * run: runs every suite the named job of .github/workflows/ci.yml runs (the literal `php tests/<x>_test.php`
 * lines, in order), each with the environment of its CI step (a step's `env:` block: the clean-install suite gets
 * its own DB_NAME there, so it never touches the shared test database), an extra ini directory in PHP_INI_SCAN_DIR
 * that enables pcov and prepends scripts/ci/coverage_prepend.php, its own data directory and its own TMPDIR. Every
 * PHP process a suite starts inherits that, so endpoint subprocesses and `php -S` servers are measured too.
 *
 * Exit status:
 *   0  every suite passed and the collection is sound
 *   1  a suite failed (reported and NOT hidden: the job fails)
 *   2  the collection is broken or the setup is unsafe: pcov not loaded, no data, a suite with no data, a suite
 *      that starts PHP children with no child data, a destructive suite pointed at the shared test database
 * Broken collection wins over a suite failure, because then the numbers are not a measurement.
 *
 * Cleanup (process group of each suite, its TMPDIR, an isolated database) runs after every suite and again on
 * exit, SIGINT and SIGTERM, whether the suite passed or not.
 *
 * report: merges the per-process records (a line counts as covered if any process executed it) and writes a JSON
 * report, a Markdown summary and optionally the untested-file list (--gaps). Coverage is of the files the suites
 * loaded; tracked application PHP files that no suite loaded are listed per area, because their executable lines
 * are unknown without loading them.
 */

const ROOT = __DIR__ . '/../..';
const COV_TEST_DB = '/^opnsense_fw_test[A-Za-z0-9_]*$/';

function cov_opt(array $argv, string $name, ?string $default = null): ?string {
    foreach ($argv as $a) {
        if (str_starts_with($a, "--{$name}=")) {
            return substr($a, strlen($name) + 3);
        }
    }
    return $default;
}

/**
 * Suites a ci.yml job runs, from its literal `php tests/<x>_test.php` lines (comments excluded), each with the
 * `env:` block of the step that runs it.
 *
 * @return array<string, array<string,string>> suite => step env
 */
function cov_ci_job_suites(string $ciFile, string $job): array {
    $lines = file($ciFile, FILE_IGNORE_NEW_LINES) ?: [];
    $in = false;
    $suites = [];
    $stepEnv = [];
    $inEnv = false;
    foreach ($lines as $line) {
        if (preg_match('/^  ([A-Za-z0-9_-]+):\s*$/', $line, $m)) {
            $in = $m[1] === $job;
            continue;
        }
        if (!$in || preg_match('/^\s*#/', $line)) {
            continue;
        }
        if (preg_match('/^      - /', $line)) {       // a new step
            $stepEnv = [];
            $inEnv = false;
        }
        if (preg_match('/^        env:\s*$/', $line)) {
            $inEnv = true;
            continue;
        }
        if ($inEnv) {
            if (preg_match('/^          ([A-Z][A-Z0-9_]*):\s*(.*?)\s*$/', $line, $m)) {
                $stepEnv[$m[1]] = trim($m[2], "\"'");
                continue;
            }
            $inEnv = false;
        }
        if (preg_match_all('#\bphp ((?:/[\w./-]+/)?tests/[A-Za-z0-9_]+_test\.php)\b#', $line, $mm)) {
            foreach ($mm[1] as $s) {
                $suites[$s] ??= $stepEnv;
            }
        }
    }
    return $suites;
}

/** A suite that drops or recreates its database must not get the shared one. */
function cov_suite_is_destructive(string $source): bool {
    return (bool)preg_match('/DROP\s+DATABASE|\bsh\s+[\w\/.$\x27" ]*make_test_db\.sh|(exec|system|passthru|proc_open|shell_exec)\s*\([^;]*make_test_db\.sh/i', cov_strip_comments($source));
}

/** Code only: the usage notes in a suite's docblock name make_test_db.sh without running it. */
function cov_strip_comments(string $source): string {
    $code = '';
    foreach (token_get_all($source) as $t) {
        if (is_array($t) && in_array($t[0], [T_COMMENT, T_DOC_COMMENT], true)) {
            continue;
        }
        $code .= is_array($t) ? $t[1] : $t;
    }
    return $code;
}

/** A suite that starts PHP processes: its children must leave coverage records. */
function cov_suite_expects_children(string $source): bool {
    // A `php -S` mock server with a router script is a test fixture, and PHP's built-in server does not apply
    // auto_prepend_file to a router script, so it cannot leave a record: it does not count as a measured child.
    // Likewise `php -r CODE`: PHP never prepends to -r code, so such a child cannot be measured (tests that need
    // the coverage of what they run start a script file instead).
    $source = (string)preg_replace('/PHP_BINARY\s*,\s*\'-S\'\s*,\s*"[^"]*"\s*,\s*[^\]]*router\.php\'\s*\]/', '', cov_strip_comments($source));
    $source = (string)preg_replace('/escapeshellarg\(PHP_BINARY\)\s*\.\s*\'[^\']*\s-r\s\'/', '', $source);
    return (bool)preg_match('/\bcall_endpoint\s*\(|PHP_BINARY|tests\/runner\.php|[\'"]php\s+(scripts|tests|cron)\//', $source);
}

function cov_mysql_cmd(array $env): string {
    $m = $env['OPNMGR_TEST_MYSQL'] ?? getenv('OPNMGR_TEST_MYSQL');
    if (is_string($m) && $m !== '') {
        return $m;
    }
    return function_exists('posix_geteuid') && posix_geteuid() === 0 ? 'mysql' : 'sudo -n mysql';
}

/** Does a database exist? null when the server could not be asked. */
function cov_db_exists(string $mysql, string $name): ?bool {
    $out = [];
    $rc = 0;
    exec($mysql . ' -u root -N -e ' . escapeshellarg("SHOW DATABASES LIKE '" . str_replace('_', '\\_', $name) . "'") . ' 2>/dev/null', $out, $rc);
    return $rc !== 0 ? null : in_array($name, array_map('trim', $out), true);
}

/** Everything a run must undo, whatever happens. */
final class CovCleanup {
    /** @var array<int,callable> */
    private static array $tasks = [];
    private static int $seq = 0;

    public static function add(callable $task): int {
        self::$tasks[++self::$seq] = $task;
        return self::$seq;
    }

    public static function run(int $id): void {
        $t = self::$tasks[$id] ?? null;
        unset(self::$tasks[$id]);
        if ($t) {
            $t();
        }
    }

    public static function all(): void {
        foreach (array_reverse(array_keys(self::$tasks)) as $id) {
            self::run($id);
        }
    }
}

function cov_rmtree(string $dir): void {
    if ($dir !== '' && is_dir($dir)) {
        exec('rm -rf ' . escapeshellarg($dir));
    }
}

/** Terminate whatever is left in a suite's process group (a `php -S` server whose suite died, for example). */
function cov_kill_group(int $pgid): int {
    if ($pgid <= 1 || !function_exists('posix_kill')) {
        return 0;
    }
    $left = 0;
    if (@posix_kill(-$pgid, 0)) {
        $left = (int)trim((string)shell_exec('pgrep -g ' . $pgid . ' 2>/dev/null | wc -l'));
        @posix_kill(-$pgid, SIGTERM);
        for ($i = 0; $i < 20 && @posix_kill(-$pgid, 0); $i++) {
            usleep(100000);
        }
        if (@posix_kill(-$pgid, 0)) {
            @posix_kill(-$pgid, SIGKILL);
        }
    }
    return $left;
}

function cov_run_suites(array $argv): int {
    $out = cov_opt($argv, 'out');
    if (!$out) {
        fwrite(STDERR, "--out=DIR is required\n");
        return 2;
    }
    $root = realpath(ROOT);
    @mkdir($out, 0700, true);
    $out = realpath($out);
    $data = "$out/data";
    $ini  = "$out/ini";
    $tmp  = "$out/tmp";
    foreach ([$data, $ini, $tmp] as $d) {
        @mkdir($d, 0700, true);
    }
    if (glob("$data/*")) {
        fwrite(STDERR, "{$data} is not empty - use a fresh --out directory, old records would be merged in\n");
        return 2;
    }

    $baseDb = (string)getenv('DB_NAME');
    if (!preg_match(COV_TEST_DB, $baseDb)) {
        fwrite(STDERR, "DB_NAME must name a test database (opnsense_fw_test*), got '{$baseDb}'\n");
        return 2;
    }

    // --ci: another workflow file (tests/coverage_runner_test.php runs fixture suites through it).
    $ciSuites = cov_ci_job_suites(cov_opt($argv, 'ci', "$root/.github/workflows/ci.yml"), cov_opt($argv, 'job', 'security-tests'));
    $suiteOpt = cov_opt($argv, 'suites');
    if ($suiteOpt !== null) {
        $suites = [];
        foreach (array_filter(explode(',', $suiteOpt)) as $s) {
            $suites[$s] = $ciSuites[$s] ?? [];
        }
    } else {
        $suites = $ciSuites;
    }
    if (!$suites) {
        fwrite(STDERR, "no suites found\n");
        return 2;
    }

    $iniText = '';
    if ($ext = cov_opt($argv, 'extension')) {
        $iniText .= "extension={$ext}\n";
    }
    // pcov.directory is "/" so a copy of the tree in a temp directory (the clean-install suite) is measured too;
    // the prepend keeps only this tree and its declared copies.
    $iniText .= "pcov.enabled=1\n"
        . "pcov.directory=/\n"
        . 'pcov.exclude="~/(vendor|tests|node_modules)/~"' . "\n"
        . "auto_prepend_file={$root}/scripts/ci/coverage_prepend.php\n";
    file_put_contents("$ini/zz-opnmgr-coverage.ini", $iniText);

    // A leading path separator keeps PHP's compiled-in scan directory (the extensions setup-php enabled) and adds ours.
    $scan = getenv('PHP_INI_SCAN_DIR');
    $env = getenv();
    $env['PHP_INI_SCAN_DIR'] = ($scan !== false && $scan !== '' ? $scan : '') . PATH_SEPARATOR . $ini;

    $check = proc_open([PHP_BINARY, '-r', 'echo extension_loaded("pcov") ? "pcov" : "none";'], [1 => ['pipe', 'w']], $p, $root,
        ['OPNMGR_COVERAGE_DIR' => ''] + $env);
    $loaded = stream_get_contents($p[1]);
    fclose($p[1]);
    proc_close($check);
    if ($loaded !== 'pcov') {
        fwrite(STDERR, "pcov is not loaded in child PHP processes - refusing to report coverage\n");
        return 2;
    }

    // Cleanup on exit and on SIGINT/SIGTERM, not only after a suite returns.
    register_shutdown_function([CovCleanup::class, 'all']);
    if (function_exists('pcntl_async_signals')) {
        pcntl_async_signals(true);
        foreach ([SIGINT, SIGTERM] as $sig) {
            pcntl_signal($sig, function () {
                CovCleanup::all();
                exit(130);
            });
        }
    }
    $setsid = trim((string)shell_exec('command -v setsid 2>/dev/null'));

    $results = [];
    $unsafe = false;
    $n = 0;
    foreach ($suites as $suite => $stepEnv) {
        $n++;
        $slug = sprintf('%03d-%s', $n, preg_replace('/[^A-Za-z0-9_]/', '_', basename($suite, '.php')));
        $source = (string)@file_get_contents(str_starts_with($suite, '/') ? $suite : "$root/$suite");

        // The runner's own environment wins over a step's (OPNMGR_TEST_MYSQL is `mysql` in CI, `sudo mysql` on a
        // host), except DB_NAME: a step that names its own database gets it.
        $senv = $env;
        foreach ($stepEnv as $k => $v) {
            if ($k === 'DB_NAME' || getenv($k) === false) {
                $senv[$k] = $v;
            }
        }
        $db = (string)($senv['DB_NAME'] ?? $baseDb);
        $isolated = $db !== $baseDb;
        $row = ['suite' => $suite, 'db' => $db, 'isolated_db' => $isolated, 'data_dir' => $slug,
                'expects_children' => cov_suite_expects_children($source)];

        if (!preg_match(COV_TEST_DB, $db)) {
            fwrite(STDERR, "=== {$suite}: refused, DB_NAME '{$db}' is not a test database\n");
            $results[] = $row + ['rc' => 2, 'seconds' => 0, 'refused' => 'not a test database'];
            $unsafe = true;
            continue;
        }
        if (cov_suite_is_destructive($source) && !$isolated) {
            fwrite(STDERR, "=== {$suite}: refused, it drops/recreates its database and would get the shared {$baseDb}; "
                . "give its ci.yml step its own DB_NAME\n");
            $results[] = $row + ['rc' => 2, 'seconds' => 0, 'refused' => 'destructive suite on the shared test database'];
            $unsafe = true;
            continue;
        }

        $sdata = "$data/$slug";
        $stmp = "$tmp/$slug";
        @mkdir($sdata, 0700, true);
        @mkdir($stmp, 0700, true);
        $senv['OPNMGR_COVERAGE_DIR'] = $sdata;
        $senv['TMPDIR'] = $stmp;
        $mysql = cov_mysql_cmd($senv);
        $baseBefore = $isolated ? cov_db_exists($mysql, $baseDb) : null;

        $pgid = 0;
        $cleanId = CovCleanup::add(function () use (&$pgid, $stmp, $isolated, $db, $mysql, &$row) {
            $row['leftover_processes'] = cov_kill_group($pgid);
            cov_rmtree($stmp);
            if ($isolated && preg_match(COV_TEST_DB, $db)) {
                exec($mysql . ' -u root -e ' . escapeshellarg("DROP DATABASE IF EXISTS `{$db}`") . ' 2>/dev/null');
                $row['isolated_db_dropped'] = cov_db_exists($mysql, $db) === false;
            }
        });

        echo "\n=== {$suite}" . ($isolated ? " (isolated database {$db})" : '') . "\n";
        $t = microtime(true);
        $cmd = $setsid !== '' ? [$setsid, PHP_BINARY, $suite] : [PHP_BINARY, $suite];
        $proc = proc_open($cmd, [0 => ['file', '/dev/null', 'r'], 1 => STDOUT, 2 => STDERR], $pipes, $root, $senv);
        $rc = 127;
        $topPid = 0;
        if (is_resource($proc)) {
            // proc_open execs directly (not a process group leader), so setsid execs too: pid = new pgid.
            $topPid = (int)proc_get_status($proc)['pid'];
            $pgid = $setsid !== '' ? $topPid : 0;
            // Poll rather than block in proc_close(), which retries its wait on EINTR: SIGINT/SIGTERM handlers
            // (the cleanup) only run between PHP statements.
            while (($st = proc_get_status($proc))['running']) {
                usleep(50000);
            }
            $rc = $st['signaled'] ? 128 + (int)$st['termsig'] : (int)$st['exitcode'];
            proc_close($proc);
        }
        CovCleanup::run($cleanId);
        $row += ['rc' => $rc, 'seconds' => round(microtime(true) - $t, 1), 'top_pid' => $topPid];
        if ($isolated) {
            $baseAfter = cov_db_exists($mysql, $baseDb);
            $row['shared_db_preserved'] = $baseBefore === null || $baseAfter === null ? null : ($baseBefore === $baseAfter);
        }
        $results[] = $row;
        echo "=== {$suite}: " . ($rc === 0 ? 'passed' : "FAILED (exit {$rc})") . "\n";
    }
    file_put_contents("$out/suites.json", json_encode($results, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES));
    cov_rmtree($tmp);

    $reportRc = cov_report(array_merge($argv, ["--data={$data}", "--suites-file={$out}/suites.json"]));
    return cov_run_outcome($reportRc, $unsafe, $results);
}

/** The run's exit code: 2 broken or unsafe, 1 a suite failed, 3 below --min (3.135.0), 0 otherwise. */
function cov_run_outcome(int $reportRc, bool $unsafe, array $results): int {
    if ($unsafe || ($reportRc !== 0 && $reportRc !== 3)) {
        return 2;
    }
    foreach ($results as $r) {
        if ($r['rc'] !== 0) {
            return 1;
        }
    }
    return $reportRc;
}

/**
 * Read every record under $dataDir (its own files and one level of per-suite directories).
 * @return array<int, array{dir:string, pid:int, script:string, lines:array<string,array<int,int>>}>
 */
function cov_load_records(string $dataDir): array {
    $records = [];
    foreach (array_merge(glob("$dataDir/*.json") ?: [], glob("$dataDir/*/*.json") ?: []) as $f) {
        $d = json_decode((string)file_get_contents($f), true);
        if (!is_array($d)) {
            continue;
        }
        $rel = substr(dirname($f), strlen($dataDir));
        $dir = ltrim($rel, '/');
        if (($d['v'] ?? null) === 2) {
            $records[] = ['dir' => $dir, 'pid' => (int)($d['pid'] ?? 0), 'script' => (string)($d['script'] ?? ''),
                          'lines' => is_array($d['lines'] ?? null) ? $d['lines'] : []];
        } else {
            // Version 1: the file is the line map.
            $records[] = ['dir' => $dir, 'pid' => 0, 'script' => '', 'lines' => $d];
        }
    }
    return $records;
}

/**
 * Areas for the untested-file list, in the order they are listed (docs/COVERAGE_GAPS.md). A file goes to the first
 * specific area that matches; api/ and root pages hold what is left in those places.
 */
function cov_area(string $file): string {
    $specific = [
        'public API'    => '#^(api/v1/|api/updates/|connect/|connect_[^/]*\.php$|inc/connect/|lib/agit8or-connect/)#',
        'inc/security'  => '#^inc/security/#',
        'auth'          => '#^(login|logout|verify2fa|twofactor[^/]*|account[^/]*|profile|change_password|reset_password|forgot_password|users?|(add|edit|get)_user)\.php$|^src/TwoFactorAuth\.php$|^inc/(auth|csrf|session|permissions|scope|mfa|totp|twofactor|password|sso|oidc)[^/]*\.php$|^api/(login|logout|twofactor|user|users|session|sso|oidc)[^/]*\.php$#',
        'enrolment'     => '#(enroll|enrol)|^agent_[^/]*\.php$|^admin/reset_agent\.php$|^api/agent_[^/]*\.php$#',
        'VPN'           => '#(^|/)(vpn|wireguard|ipsec|openvpn)[^/]*|^inc/vpn/#',
        'backups'       => '#backup#',
        'emergency'     => '#emergency#',
        'integrations'  => '#^inc/integrations/|integration#',
    ];
    foreach ($specific as $area => $re) {
        if (preg_match($re, $file)) {
            return $area;
        }
    }
    if (str_starts_with($file, 'api/')) {
        return 'api/';
    }
    if (!str_contains($file, '/')) {
        return 'root pages';
    }
    return match (true) {
        str_starts_with($file, 'inc/')     => 'other inc/',
        str_starts_with($file, 'cron/')    => 'cron/',
        str_starts_with($file, 'scripts/') => 'scripts/',
        default                            => 'other',
    };
}

const COV_AREA_ORDER = ['api/', 'root pages', 'inc/security', 'auth', 'enrolment', 'VPN', 'backups', 'emergency',
                        'integrations', 'public API', 'other inc/', 'cron/', 'scripts/', 'other'];

function cov_report(array $argv): int {
    $dataDir = cov_opt($argv, 'data');
    if (!$dataDir || !is_dir($dataDir)) {
        fwrite(STDERR, "--data=DIR is required\n");
        return 2;
    }
    $dataDir = rtrim($dataDir, '/');
    $records = cov_load_records($dataDir);
    $merged = [];
    foreach ($records as $r) {
        foreach ($r['lines'] as $file => $lines) {
            foreach ($lines as $line => $hit) {
                $merged[$file][$line] = max($merged[$file][$line] ?? -1, (int)$hit);
            }
        }
    }

    $suites = [];
    if (($sf = cov_opt($argv, 'suites-file')) && is_file($sf)) {
        $suites = json_decode((string)file_get_contents($sf), true) ?: [];
    }

    // Collection checks: any of these means the numbers are not a measurement.
    $broken = [];
    if (!$records) {
        $broken[] = "no coverage records in {$dataDir} - the prepend file did not run";
    } elseif (!$merged) {
        $broken[] = 'zero application files measured - the records hold no application file';
    }
    foreach ($suites as &$s) {
        if (!empty($s['refused'])) {
            $broken[] = "{$s['suite']}: refused ({$s['refused']})";
            continue;
        }
        $mine = array_filter($records, fn($r) => $r['dir'] === ($s['data_dir'] ?? ''));
        $s['processes'] = count($mine);
        $s['child_processes'] = count(array_filter($mine, fn($r) => $r['pid'] !== (int)($s['top_pid'] ?? -1)));
        if ($s['processes'] === 0) {
            $broken[] = "{$s['suite']}: produced no coverage data (its own process wrote no record)";
        } elseif (!empty($s['expects_children']) && $s['child_processes'] === 0) {
            $broken[] = "{$s['suite']}: starts PHP child processes but none left coverage data";
        }
        if (array_key_exists('shared_db_preserved', $s) && $s['shared_db_preserved'] === false) {
            $broken[] = "{$s['suite']}: the shared test database {$s['db']} did not survive the isolated suite";
        }
    }
    unset($s);

    $files = [];
    $dirs = [];
    $tot = ['executable' => 0, 'covered' => 0];
    ksort($merged);
    foreach ($merged as $file => $lines) {
        $exe = count($lines);
        $cov = count(array_filter($lines, fn($h) => $h > 0));
        $files[$file] = ['covered' => $cov, 'executable' => $exe, 'percent' => $exe ? round(100 * $cov / $exe, 1) : 0.0];
        $dir = str_contains($file, '/') ? dirname($file) : '.';
        $dir = explode('/', $dir)[0] . (substr_count($dir, '/') ? '/' . explode('/', $dir)[1] : '');
        $dirs[$dir]['executable'] = ($dirs[$dir]['executable'] ?? 0) + $exe;
        $dirs[$dir]['covered'] = ($dirs[$dir]['covered'] ?? 0) + $cov;
        $dirs[$dir]['files'] = ($dirs[$dir]['files'] ?? 0) + 1;
        $tot['executable'] += $exe;
        $tot['covered'] += $cov;
    }
    foreach ($dirs as &$d) {
        $d['percent'] = $d['executable'] ? round(100 * $d['covered'] / $d['executable'], 1) : 0.0;
    }
    unset($d);
    ksort($dirs);

    // Application PHP files no suite loaded (agents, plugins and third-party code are not the manager's PHP).
    $root = realpath(ROOT);
    $tracked = [];
    exec('git -C ' . escapeshellarg($root) . " ls-files -z -- '*.php'", $o);
    foreach (explode("\0", implode("\n", $o)) as $f) {
        $f = trim($f);
        if ($f !== '' && !preg_match('#^(vendor|tests|backups|plugin|agent|scripts/ci|node_modules|\.archive)/#', $f)) {
            $tracked[$f] = true;
        }
    }
    $unloaded = array_values(array_diff(array_keys($tracked), array_keys($merged)));
    sort($unloaded);

    // Per area: loaded coverage and the files no suite loaded, biggest first (source lines, a size proxy).
    $areas = [];
    foreach (COV_AREA_ORDER as $a) {
        $areas[$a] = ['files_tracked' => 0, 'files_loaded' => 0, 'lines_executable' => 0, 'lines_covered' => 0, 'unloaded' => []];
    }
    foreach (array_keys($tracked) as $f) {
        $a = cov_area($f);
        $areas[$a]['files_tracked']++;
        if (isset($files[$f])) {
            $areas[$a]['files_loaded']++;
            $areas[$a]['lines_executable'] += $files[$f]['executable'];
            $areas[$a]['lines_covered'] += $files[$f]['covered'];
        }
    }
    foreach ($merged as $f => $_) {
        if (!isset($tracked[$f])) {         // loaded but untracked (a test fixture in the tree): still counted by area
            $a = cov_area($f);
            $areas[$a]['files_loaded']++;
            $areas[$a]['lines_executable'] += $files[$f]['executable'];
            $areas[$a]['lines_covered'] += $files[$f]['covered'];
        }
    }
    foreach ($unloaded as $f) {
        $src = @file("$root/$f", FILE_IGNORE_NEW_LINES) ?: [];
        $areas[cov_area($f)]['unloaded'][$f] = count(array_filter($src, fn($l) => trim($l) !== ''));
    }
    foreach ($areas as $a => &$x) {
        arsort($x['unloaded']);
        $x['percent'] = $x['lines_executable'] ? round(100 * $x['lines_covered'] / $x['lines_executable'], 1) : 0.0;
    }
    unset($x);
    $areas = array_filter($areas, fn($x) => $x['files_tracked'] > 0 || $x['files_loaded'] > 0);

    $failed = array_values(array_filter($suites, fn($s) => ($s['rc'] ?? 0) !== 0));
    $report = [
        'tool'     => 'pcov',
        'php'      => PHP_VERSION,
        'measured' => 'line coverage of application PHP files loaded by the suites, merged across ' . count($records) . ' PHP processes',
        'collection_ok' => !$broken,
        'collection_errors' => $broken,
        'totals'   => [
            'lines_executable' => $tot['executable'],
            'lines_covered'    => $tot['covered'],
            'percent'          => $tot['executable'] ? round(100 * $tot['covered'] / $tot['executable'], 1) : 0.0,
            'files_loaded'     => count($merged),
            'files_tracked'    => count($tracked),
            'files_unloaded'   => count($unloaded),
            'processes'        => count($records),
        ],
        'suites'      => $suites,
        'areas'       => $areas,
        'directories' => $dirs,
        'files'       => $files,
        'unloaded'    => $unloaded,
    ];
    $json = cov_opt($argv, 'json', "$dataDir/../coverage.json");
    file_put_contents($json, json_encode($report, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES));

    $t = $report['totals'];
    $md  = "## Code coverage (pcov)\n\n";
    if ($broken) {
        $md .= "**Collection is broken - these numbers are not a measurement:**\n\n";
        foreach ($broken as $b) {
            $md .= "- {$b}\n";
        }
        $md .= "\n";
    }
    $md .= sprintf("**%.1f%%** of executable lines in the %d application PHP files the suites loaded (%d of %d lines, %d PHP processes).\n\n",
        $t['percent'], $t['files_loaded'], $t['lines_covered'], $t['lines_executable'], $t['processes']);
    $md .= sprintf("%d of %d tracked application PHP files were never loaded by any suite; they are not in the percentage "
        . "(listed per area below and in the JSON report).\n\n", $t['files_unloaded'], $t['files_tracked']);
    if ($suites) {
        $md .= sprintf("Suites: %d run, %d failed under coverage%s.\n\n", count($suites), count($failed),
            $failed ? ' (' . implode(', ', array_map(fn($s) => basename($s['suite']) . " exit {$s['rc']}", $failed)) . ')' : '');
    }
    $md .= "| Area | Files loaded / tracked | Lines | Covered | Not loaded |\n|---|---:|---:|---:|---:|\n";
    foreach ($areas as $name => $a) {
        $md .= sprintf("| %s | %d / %d | %d | %.1f%% | %d |\n", $name, $a['files_loaded'], $a['files_tracked'],
            $a['lines_executable'], $a['percent'], count($a['unloaded']));
    }
    $md .= "\n<details><summary>Per directory</summary>\n\n| Directory | Files | Lines | Covered |\n|---|---:|---:|---:|\n";
    foreach ($dirs as $name => $d) {
        $md .= sprintf("| `%s` | %d | %d | %.1f%% |\n", $name, $d['files'], $d['executable'], $d['percent']);
    }
    $md .= "\n</details>\n";
    $big = array_filter($files, fn($f) => $f['executable'] >= 50);
    uasort($big, fn($a, $b) => [$a['percent'], -$a['executable']] <=> [$b['percent'], -$b['executable']]);
    $md .= "\n<details><summary>Least covered loaded files (50+ executable lines)</summary>\n\n| File | Lines | Covered |\n|---|---:|---:|\n";
    foreach (array_slice($big, 0, 25, true) as $name => $f) {
        $md .= sprintf("| `%s` | %d | %.1f%% |\n", $name, $f['executable'], $f['percent']);
    }
    $md .= "\n</details>\n";
    $md .= "\n<details><summary>Files no suite loads, by area (largest first)</summary>\n\n" . cov_gaps_markdown($areas) . "\n</details>\n";

    if ($summary = cov_opt($argv, 'summary')) {
        file_put_contents($summary, $md, FILE_APPEND);
    }
    if ($gaps = cov_opt($argv, 'gaps')) {
        file_put_contents($gaps, cov_gaps_markdown($areas));
    }
    echo "\n" . $md;
    if ($broken) {
        fwrite(STDERR, "coverage collection is broken:\n  " . implode("\n  ", $broken) . "\n");
        return 2;
    }
    return cov_min_check($argv, (float)$t['percent']);
}

/** --min (3.135.0): 3 when line coverage is below it (said on stderr and in the summary), else 0. */
function cov_min_check(array $argv, float $percent): int {
    $min = cov_opt($argv, 'min');
    if ($min === null || $min === '' || !cov_below_min($percent, (float)$min)) {
        return 0;
    }
    $msg = sprintf('Line coverage %.1f%% is below the minimum of %.1f%%.', $percent, (float)$min);
    fwrite(STDERR, $msg . "\n");
    if ($summary = cov_opt($argv, 'summary')) {
        file_put_contents($summary, "\n**{$msg}** Add tests for the code that lost coverage, or record a reviewed lower minimum.\n", FILE_APPEND);
    }
    return 3;
}

/** Whether a measured coverage is below the required minimum (3.135.0). Rounded as reported, to one decimal. */
function cov_below_min(float $percent, float $min): bool {
    return round($percent, 1) < round($min, 1);
}

/** The untested-file list: per area in COV_AREA_ORDER, largest file first. */
function cov_gaps_markdown(array $areas): string {
    // Priority list: up to five of the largest files per area, areas in COV_AREA_ORDER, forty in all - so every area
    // with gaps is represented rather than the first area filling the list.
    $top = [];
    foreach ($areas as $name => $a) {
        foreach (array_slice($a['unloaded'], 0, 5, true) as $f => $lines) {
            if (count($top) < 40) {
                $top[] = sprintf("| %d | %s | `%s` | %d |", count($top) + 1, $name, $f, $lines);
            }
        }
    }
    $md = $top ? "\n#### Priority list (up to five largest per area, in area order)\n\n| # | Area | File | Source lines |\n|---:|---|---|---:|\n"
        . implode("\n", $top) . "\n" : '';
    foreach ($areas as $name => $a) {
        if (!$a['unloaded']) {
            continue;
        }
        $md .= sprintf("\n#### %s (%d of %d files not loaded)\n\n| File | Source lines |\n|---|---:|\n",
            $name, count($a['unloaded']), $a['files_tracked']);
        foreach ($a['unloaded'] as $f => $lines) {
            $md .= sprintf("| `%s` | %d |\n", $f, $lines);
        }
    }
    return $md;
}

$cmd = $argv[1] ?? '';
exit(match ($cmd) {
    'run'    => cov_run_suites(array_slice($argv, 2)),
    'report' => cov_report(array_slice($argv, 2)),
    default  => (function () { fwrite(STDERR, "usage: coverage.php run|report ...\n"); return 2; })(),
});
