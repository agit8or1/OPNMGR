<?php
/**
 * The coverage runner (scripts/ci/coverage.php) measures honestly and cleans up after itself.
 *
 *   1. Broken collection fails (exit 2): no records, records without an application file, pcov not loaded,
 *      a suite whose PHP children left no data, a destructive suite pointed at the shared test database.
 *   2. A suite whose ci.yml step names its own DB_NAME (the clean-install suite) runs on that database, which is
 *      dropped afterwards; the shared test database is untouched.
 *   3. Cleanup runs when a suite fails (and the failure fails the run, exit 1) and when the runner is interrupted:
 *      the suite's leftover processes, its TMPDIR and its isolated database are gone.
 *   4. Child processes are measured: a `php -r` child and a `php -S` request, merged into the report.
 *
 * Fixture suites and a fixture workflow live in a temp directory and run through `coverage.php run --ci=`.
 * Needs pcov: loaded already (the CI coverage job), or OPNMGR_PCOV_EXTENSION=/path/to/pcov.so. Without it the
 * suite fails - it never passes without having measured anything. Needs a MariaDB client as in
 * tests/lib/make_test_db.sh (OPNMGR_TEST_MYSQL, or sudo mysql).
 *
 *   DB_NAME=opnsense_fw_test OPNMGR_PCOV_EXTENSION=/path/pcov.so php tests/coverage_runner_test.php
 */

require_once __DIR__ . '/bootstrap.php';

$R = TEST_ROOT;
$runner = "{$R}/scripts/ci/coverage.php";
$work = sys_get_temp_dir() . '/opnmgr-covrun-' . bin2hex(random_bytes(4));
$isoDb = 'opnsense_fw_test_cov_iso_' . bin2hex(random_bytes(3));
$mysql = getenv('OPNMGR_TEST_MYSQL') ?: (posix_geteuid() === 0 ? 'mysql' : 'sudo -n mysql');
mkdir("{$work}/tests", 0700, true);
mkdir("{$work}/marks", 0700, true);

$dbExists = function (string $name) use ($mysql): ?bool {
    exec($mysql . ' -u root -N -e ' . escapeshellarg("SHOW DATABASES LIKE '" . str_replace('_', '\\_', $name) . "'") . ' 2>/dev/null', $o, $rc);
    return $rc !== 0 ? null : in_array($name, array_map('trim', $o), true);
};
register_shutdown_function(function () use ($work, $isoDb, $mysql) {
    // Belt and braces: whatever the runner left (the point of this suite is that it leaves nothing).
    foreach ((array)glob("{$work}/marks/*.pid") as $f) {
        $pid = (int)@file_get_contents((string)$f);
        if ($pid > 1) {
            @posix_kill($pid, SIGKILL);
        }
    }
    exec($mysql . ' -u root -e ' . escapeshellarg("DROP DATABASE IF EXISTS `{$isoDb}`") . ' 2>/dev/null');
    exec('rm -rf ' . escapeshellarg($work));
});

// pcov for the runner's children.
$ext = [];
exec(escapeshellarg(PHP_BINARY) . ' -r ' . escapeshellarg('echo extension_loaded("pcov") ? 1 : 0;'), $o);
if (($o[0] ?? '0') !== '1') {
    $so = (string)getenv('OPNMGR_PCOV_EXTENSION');
    if ($so === '' || !is_file($so)) {
        T::ok(false, 'pcov is available (loaded, or OPNMGR_PCOV_EXTENSION names pcov.so) - nothing can be measured without it');
        exit(T::summary());
    }
    $ext = ["--extension={$so}"];
}

// ---------------------------------------------------------------------------------------------------------------
// Fixture suites. They are plain PHP (no bootstrap): the runner is what is under test.
// Each loads one application file in its own process, as every real suite does (a run with no application file
// measured is refused).
$suite = fn(string $name, string $body) => file_put_contents("{$work}/tests/{$name}_test.php",
    "<?php\nrequire_once getenv('COVTEST_ROOT') . '/inc/tag_colour.php';\n" . $body);

$suite('iso', <<<'PHP'
$db = (string)getenv('DB_NAME');
file_put_contents(getenv('COVTEST_MARKS') . '/iso.db', $db);
exec(getenv('OPNMGR_TEST_MYSQL') . ' -u root -e ' . escapeshellarg("CREATE DATABASE IF NOT EXISTS `{$db}`"), $o, $rc);
file_put_contents(getenv('COVTEST_MARKS') . '/iso.created', (string)$rc);
$teardown = "DROP DATABASE IF EXISTS `{$db}`";   // what a destructive suite runs; the runner drops it anyway
exit($rc);
PHP);

$suite('shared', <<<'PHP'
file_put_contents(getenv('COVTEST_MARKS') . '/shared.ran', '1');
$teardown = 'DROP DATABASE IF EXISTS `x`';
exit(0);
PHP);

$suite('fail', <<<'PHP'
$db = (string)getenv('DB_NAME');
exec(getenv('OPNMGR_TEST_MYSQL') . ' -u root -e ' . escapeshellarg("CREATE DATABASE IF NOT EXISTS `{$db}`"));
$teardown = 'DROP DATABASE';
file_put_contents(getenv('TMPDIR') . '/scratch', 'x');
file_put_contents(getenv('COVTEST_MARKS') . '/fail.tmpdir', getenv('TMPDIR'));
file_put_contents(getenv('COVTEST_MARKS') . '/fail.pid', trim((string)shell_exec('sleep 300 >/dev/null 2>&1 & echo $!')));
echo "1 passed, 1 failed\n";
exit(1);
PHP);

$suite('interrupt', <<<'PHP'
$db = (string)getenv('DB_NAME');
exec(getenv('OPNMGR_TEST_MYSQL') . ' -u root -e ' . escapeshellarg("CREATE DATABASE IF NOT EXISTS `{$db}`"));
$teardown = 'DROP DATABASE';
file_put_contents(getenv('COVTEST_MARKS') . '/int.tmpdir', getenv('TMPDIR'));
file_put_contents(getenv('COVTEST_MARKS') . '/int.pid', trim((string)shell_exec('sleep 300 >/dev/null 2>&1 & echo $!')));
file_put_contents(getenv('COVTEST_MARKS') . '/int.ready', '1');
sleep(120);
exit(0);
PHP);

$suite('children', <<<'PHP'
$root = (string)getenv('COVTEST_ROOT');
// A script file, not `php -r`: PHP applies auto_prepend_file to neither -r code nor a `php -S` router script.
file_put_contents(getenv('TMPDIR') . '/child.php', '<?php require ' . var_export($root . '/inc/format_speed.php', true) . '; echo format_speed(1500);');
$ok = trim((string)shell_exec(escapeshellarg(PHP_BINARY) . ' ' . escapeshellarg(getenv('TMPDIR') . '/child.php'))) === '1.5 Gbps';
$doc = getenv('TMPDIR') . '/doc';
mkdir($doc);
file_put_contents("{$doc}/index.php", '<?php require ' . var_export($root . '/inc/format_speed.php', true) . '; echo format_speed(950);');
$s = stream_socket_server('tcp://127.0.0.1:0'); $port = (int)substr((string)strrchr((string)stream_socket_get_name($s, false), ':'), 1); fclose($s);
$srv = proc_open([PHP_BINARY, '-S', "127.0.0.1:{$port}", '-t', $doc], [0 => ['file', '/dev/null', 'r'], 1 => ['file', '/dev/null', 'w'], 2 => ['file', '/dev/null', 'w']], $p, $doc);
$body = '';
for ($i = 0; $i < 50 && $body === ''; $i++) { usleep(100000); $body = (string)@file_get_contents("http://127.0.0.1:{$port}/index.php"); }
usleep(300000);   // the request's record is written after the response
proc_terminate($srv);
echo $ok && $body === '950 Mbps' ? "1 passed, 0 failed\n" : "0 passed, 1 failed ({$body})\n";
exit($ok && $body === '950 Mbps' ? 0 : 1);
PHP);

$suite('nochild', <<<'PHP'
// A child started with an environment that drops PHP_INI_SCAN_DIR is not measured.
file_put_contents(getenv('TMPDIR') . '/c.php', '<?php echo 1;');
exec('env -i PATH=/usr/bin:/bin ' . escapeshellarg(PHP_BINARY) . ' ' . escapeshellarg(getenv('TMPDIR') . '/c.php'));
exit(0);
PHP);

$ci = "jobs:\n";
foreach (['isolated' => ['iso'], 'unsafe' => ['shared'], 'failing' => ['fail'], 'interrupted' => ['interrupt'],
          'children' => ['children'], 'nochild' => ['nochild']] as $job => $names) {
    $ci .= "  {$job}:\n    steps:\n";
    foreach ($names as $n) {
        $ci .= "      - name: {$n}\n";
        if (in_array($n, ['iso', 'fail', 'interrupt'], true)) {
            $ci .= "        env:\n          DB_NAME: {$isoDb}\n";
        }
        $ci .= "        run: php {$work}/tests/{$n}_test.php\n";
    }
}
file_put_contents("{$work}/ci.yml", $ci);

$baseDb = (string)getenv('DB_NAME');
$env = getenv();
$env['COVTEST_MARKS'] = "{$work}/marks";
$env['COVTEST_ROOT'] = $R;
$env['OPNMGR_TEST_MYSQL'] = $mysql;

/** Run the runner; returns [exit code, output, coverage.json, out dir]. */
$run = function (string $job, array $extraEnv = [], array $args = []) use ($runner, $work, $env, $ext) {
    $out = "{$work}/out-{$job}-" . bin2hex(random_bytes(2));
    $p = proc_open(array_merge([PHP_BINARY, $runner, 'run', "--out={$out}", "--ci={$work}/ci.yml", "--job={$job}"], $args, $ext),
        [0 => ['file', '/dev/null', 'r'], 1 => ['pipe', 'w'], 2 => ['pipe', 'w']], $pipes, TEST_ROOT, $extraEnv + $env);
    $text = stream_get_contents($pipes[1]) . stream_get_contents($pipes[2]);
    $rc = proc_close($p);
    return [$rc, $text, json_decode((string)@file_get_contents("{$out}/coverage.json"), true), $out];
};
$alive = fn(int $pid) => $pid > 1 && @posix_kill($pid, 0);

// ===============================================================================================================
T::group('1. Broken collection fails');

$rep = function (string $data, array $args = []) use ($runner) {
    exec(implode(' ', array_map('escapeshellarg', array_merge([PHP_BINARY, $runner, 'report', "--data={$data}", "--json={$data}/../c.json"], $args))) . ' 2>&1', $o, $rc);
    return [$rc, implode("\n", $o), json_decode((string)@file_get_contents("{$data}/../c.json"), true)];
};
mkdir("{$work}/r1/data", 0700, true);
[$rc] = $rep("{$work}/r1/data");
T::eq(2, $rc, 'no records at all: exit 2');

mkdir("{$work}/r2/data/001-a", 0700, true);
file_put_contents("{$work}/r2/data/001-a/1-x.json", json_encode(['v' => 2, 'pid' => 1, 'sapi' => 'cli', 'script' => 'tests/a_test.php', 'lines' => new stdClass()]));
[$rc, $txt] = $rep("{$work}/r2/data");
T::ok($rc === 2 && str_contains($txt, 'zero application files measured'), 'records without any application file: exit 2');

mkdir("{$work}/r3/data/001-a", 0700, true);
mkdir("{$work}/r3/data/002-b", 0700, true);
file_put_contents("{$work}/r3/data/001-a/1-x.json", json_encode(['v' => 2, 'pid' => 10, 'sapi' => 'cli', 'script' => 'tests/a_test.php', 'lines' => ['inc/a.php' => [3 => 1]]]));
file_put_contents("{$work}/r3/suites.json", json_encode([
    ['suite' => 'tests/a_test.php', 'rc' => 0, 'data_dir' => '001-a', 'top_pid' => 10, 'expects_children' => false],
    ['suite' => 'tests/b_test.php', 'rc' => 0, 'data_dir' => '002-b', 'top_pid' => 11, 'expects_children' => false],
]));
[$rc, $txt, $j] = $rep("{$work}/r3/data", ["--suites-file={$work}/r3/suites.json"]);
T::ok($rc === 2 && str_contains($txt, 'tests/b_test.php: produced no coverage data'), 'a suite that produced no coverage data: exit 2, named');
T::eq(false, $j['collection_ok'] ?? null, 'and the JSON report says the collection is broken');

file_put_contents("{$work}/r3/suites.json", json_encode([
    ['suite' => 'tests/a_test.php', 'rc' => 0, 'data_dir' => '001-a', 'top_pid' => 10, 'expects_children' => true],
]));
[$rc, $txt] = $rep("{$work}/r3/data", ["--suites-file={$work}/r3/suites.json"]);
T::ok($rc === 2 && str_contains($txt, 'none left coverage data'), 'a suite that starts PHP children with no child records: exit 2');

file_put_contents("{$work}/r3/data/001-a/2-y.json", json_encode(['v' => 2, 'pid' => 12, 'sapi' => 'cli', 'script' => 'api/x.php', 'lines' => ['inc/a.php' => [3 => -1, 4 => 1]]]));
[$rc, , $j] = $rep("{$work}/r3/data", ["--suites-file={$work}/r3/suites.json"]);
T::ok($rc === 0 && ($j['files']['inc/a.php']['covered'] ?? 0) === 2 && ($j['suites'][0]['child_processes'] ?? 0) === 1,
      'with a child record the same report passes and merges both processes');
// 3.135.0: --min enforces a minimum (CI passes the project minimum); below it is exit 3, not "broken".
$pct = (float)($j['totals']['percent'] ?? 0);
[$rc, $txt] = $rep("{$work}/r3/data", ["--suites-file={$work}/r3/suites.json", '--min=' . ($pct + 0.1)]);
T::ok($rc === 3 && str_contains($txt, 'is below the minimum'), "coverage {$pct}% under a higher --min: exit 3, said so");
[$rc] = $rep("{$work}/r3/data", ["--suites-file={$work}/r3/suites.json", '--min=' . $pct]);
T::eq(0, $rc, 'exactly at the minimum passes');

[$rc, $txt] = $run('children', ['PHP_INI_SCAN_DIR' => "{$work}/r1"], ['--extension=/nonexistent/pcov.so']);
T::ok($rc === 2 && str_contains($txt, 'pcov is not loaded'), 'pcov not loadable in child processes: exit 2 before any suite runs');

[$rc, $txt, $j] = $run('nochild');
T::ok($rc === 2 && str_contains($txt, 'nochild_test.php: starts PHP child processes but none left coverage data'),
      'a real run whose PHP child dropped the coverage environment: exit 2');

[$rc, $txt] = $run('unsafe');
T::ok($rc === 2 && str_contains($txt, 'would get the shared'), 'a destructive suite without its own database is refused: exit 2');
T::ok(!is_file("{$work}/marks/shared.ran"), 'and never started');

// ===============================================================================================================
T::group('2. The clean-install style suite gets its own database');

T::ok($dbExists($baseDb) === true, "the shared test database {$baseDb} exists before");
[$rc, $txt, $j] = $run('isolated');
T::eq(0, $rc, 'the run passes' . ($rc !== 0 ? ': ' . substr(trim($txt), -300) : ''));
T::eq($isoDb, (string)@file_get_contents("{$work}/marks/iso.db"), 'the suite ran with the DB_NAME of its ci.yml step');
T::eq('0', (string)@file_get_contents("{$work}/marks/iso.created"), 'and created that database');
T::eq(false, $dbExists($isoDb), 'which the runner dropped afterwards');
T::eq(true, $j['suites'][0]['isolated_db'] ?? null, 'the report marks the suite isolated');
T::eq(true, $j['suites'][0]['shared_db_preserved'] ?? null, 'and records that the shared test database survived');
T::ok($dbExists($baseDb) === true, "the shared test database {$baseDb} still exists");
$ci = (string)file_get_contents("{$R}/.github/workflows/ci.yml");
T::ok((bool)preg_match('/name: Clean manager to first firewall\n\s+env:\n\s+DB_NAME: opnsense_fw_test_clean\n/', $ci),
      'ci.yml gives the clean-install suite its own database, which the coverage job inherits');

// ===============================================================================================================
T::group('3. Cleanup runs when a suite fails and when the runner is interrupted');

[$rc, $txt, $j] = $run('failing');
T::eq(1, $rc, 'a failing suite fails the run (exit 1), it is not hidden');
T::ok(str_contains($txt, 'fail_test.php: FAILED (exit 1)'), 'and is named');
$pid = (int)@file_get_contents("{$work}/marks/fail.pid");
T::ok($pid > 1 && !$alive($pid), 'the process it left running was terminated');
$tmp = (string)@file_get_contents("{$work}/marks/fail.tmpdir");
T::ok($tmp !== '' && !is_dir($tmp), 'its TMPDIR was removed');
T::eq(false, $dbExists($isoDb), 'its isolated database was dropped');
T::ok(($j['collection_ok'] ?? null) === true, 'the coverage of the failed suite is still reported');

$out = "{$work}/out-int";
$p = proc_open(array_merge([PHP_BINARY, $runner, 'run', "--out={$out}", "--ci={$work}/ci.yml", '--job=interrupted'], $ext),
    [0 => ['file', '/dev/null', 'r'], 1 => ['file', '/dev/null', 'w'], 2 => ['file', '/dev/null', 'w']], $pp, TEST_ROOT, $env);
for ($i = 0; $i < 200 && !is_file("{$work}/marks/int.ready"); $i++) {
    usleep(100000);
}
T::ok(is_file("{$work}/marks/int.ready") && $dbExists($isoDb) === true, 'the interrupted suite was running with its database');
proc_terminate($p, SIGTERM);
for ($i = 0; $i < 100 && proc_get_status($p)['running']; $i++) {
    usleep(100000);
}
$st = proc_get_status($p);
T::ok(!$st['running'], 'SIGTERM stops the runner');
proc_close($p);
$pid = (int)@file_get_contents("{$work}/marks/int.pid");
T::ok($pid > 1 && !$alive($pid), 'the suite\'s processes were terminated');
$tmp = (string)@file_get_contents("{$work}/marks/int.tmpdir");
T::ok($tmp !== '' && !is_dir($tmp), 'its TMPDIR was removed');
T::eq(false, $dbExists($isoDb), 'its isolated database was dropped');

// ===============================================================================================================
T::group('4. Child processes are measured');

[$rc, $txt, $j] = $run('children');
T::eq(0, $rc, 'the run passes' . ($rc !== 0 ? ': ' . substr(trim($txt), -300) : ''));
$f = $j['files']['inc/format_speed.php'] ?? null;
T::ok(is_array($f) && $f['covered'] > 0, 'a file only the children loaded is in the report: ' . json_encode($f));
T::ok(($j['suites'][0]['child_processes'] ?? 0) >= 2, 'records from a `php child.php` process and a `php -S` request: '
      . (int)($j['suites'][0]['child_processes'] ?? 0) . ' child records');
T::ok(($j['suites'][0]['processes'] ?? 0) === ($j['suites'][0]['child_processes'] ?? 0) + 1, 'plus the suite\'s own process');
// format_speed(1500) in one child and format_speed(950) in the other: both branches only once merged.
$recs = array_map(fn($x) => json_decode((string)file_get_contents($x), true), glob("{$work}/out-children-*/data/*/*.json") ?: []);
$per = array_values(array_filter(array_map(fn($r) => $r['lines']['inc/format_speed.php'] ?? null, $recs)));
$branchLines = [];
foreach ($per as $lines) {
    $branchLines[] = array_keys(array_filter($lines, fn($h) => $h > 0));
}
$union = $branchLines ? array_unique(array_merge(...$branchLines)) : [];
T::ok(count($per) === 2 && count($union) === $f['covered'] && $f['covered'] > max(array_map('count', $branchLines ?: [[]])),
      'the report is the union of both children (each covered one branch)');

exit(T::summary());
