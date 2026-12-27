<?php
/**
 * Snyk scan of the manager's own code (roadmap secmon.snyk), without the network.
 *
 *   tests/lib/make_test_db.sh && DB_NAME=opnsense_fw_test php tests/snyk_scan_test.php
 *
 * A stand-in `snyk` (and `npm`, `sudo`) on PATH prints fixture output from
 * tests/fixtures/snyk/ with the real CLI's exit codes (0 clean, 1 issues,
 * 2 failure) and records its arguments, the token it was given and its parent
 * process's command line. Covered: the scan definitions and selection, result
 * parsing of fixture JSON and text, the overall status, the runner end to end
 * (progress file and database row), the refusal without a token, the token
 * kept off every command line, and the page's permission, CSRF and token
 * validation paths.
 *
 * Fixed with this suite: the token was on the argv of the /bin/sh that ran each
 * scan (and of `snyk whoami` and `snyk config set`); `snyk code test` finding
 * issues (exit 1) was reported as a failed scan; a scan where everything failed
 * was stored as a completed scan with no findings; the page counted any output
 * of `snyk config get api` as configured.
 */

require_once __DIR__ . '/bootstrap.php';
require_once TEST_ROOT . '/inc/bootstrap_agent.php';
require_once TEST_ROOT . '/inc/snyk_scan.php';

$FIX   = TEST_ROOT . '/tests/fixtures/snyk';
$tmp   = sys_get_temp_dir() . '/opnmgr-snyk-test-' . getmypid();
$bin   = $tmp . '/bin';
$log   = $tmp . '/stub.log';
$TOKEN = 'test-token-' . bin2hex(random_bytes(6));
@mkdir($bin, 0700, true);

$envFile   = TEST_ROOT . '/.env';
$envBefore = file_exists($envFile) ? file_get_contents($envFile) : null;
$made = ['users' => []];
$t0 = time();
register_shutdown_function(function () use (&$made, $tmp, $envFile, $envBefore, $t0) {
    if ($envBefore !== null) {
        file_put_contents($envFile, $envBefore);
    }
    foreach ($made['users'] as $u) { try { db()->prepare('DELETE FROM users WHERE id = ?')->execute([$u]); } catch (Throwable $e) {} }
    try { db()->prepare('DELETE FROM snyk_scan_results WHERE created_at >= FROM_UNIXTIME(?) AND scan_output LIKE ?')->execute([$t0 - 5, '%example-org%']); } catch (Throwable $e) {}
    try { db()->prepare('DELETE FROM snyk_scan_results WHERE created_at >= FROM_UNIXTIME(?) AND scan_output LIKE ?')->execute([$t0 - 5, '%SNYK-0005%']); } catch (Throwable $e) {}
    foreach (glob('/tmp/snyk_scan_snyktest_*.json') ?: [] as $f) { @unlink($f); }
    exec('rm -rf ' . escapeshellarg($tmp));
});

// ---------------------------------------------------------------------------
// Stand-ins. STUB_MODE selects failures; every call is logged.
file_put_contents("$bin/snyk", <<<SH
#!/bin/sh
parent=\$(tr '\\000' ' ' < /proc/\$PPID/cmdline 2>/dev/null)
printf 'ARGV:%s|TOKEN:%s|PARENT:%s\\n' "\$*" "\${SNYK_TOKEN:-}" "\$parent" >> "\$STUB_LOG"
case "\$STUB_MODE" in
  authfail) printf ' ERROR   Authentication error (SNYK-0005)\\n         Authentication credentials not recognized.\\n'; exit 2 ;;
esac
case "\$*" in
  "--version") echo "1.1300.0" ;;
  "whoami --experimental") echo "example-user" ;;
  "test") cat "$FIX/sca.txt"; exit 1 ;;
  "test --json") cat "$FIX/license.json"; exit 1 ;;
  "code test")
    if [ "\$STUB_MODE" = codeoff ]; then printf ' ERROR   Unspecified Error (SNYK-CODE-0005)\\n'; exit 2; fi
    cat "$FIX/code.txt"; exit 1 ;;
  "iac test") cat "$FIX/clean.txt"; exit 0 ;;
  *) echo "unexpected arguments: \$*"; exit 2 ;;
esac
SH);
file_put_contents("$bin/npm", "#!/bin/sh\necho '{}'\n");
file_put_contents("$bin/sudo", "#!/bin/sh\nprintf 'SUDO:%s\\n' \"\$*\" >> \"\$STUB_LOG\"\nexit 1\n");
foreach (['snyk', 'npm', 'sudo'] as $f) { chmod("$bin/$f", 0700); }
symlink(PHP_BINARY, "$bin/php");

putenv('PATH=' . $bin . ':/usr/bin:/bin');
putenv('STUB_LOG=' . $log);
putenv('STUB_MODE=');
$stubLog = function () use ($log): string { $s = (string)@file_get_contents($log); @unlink($log); return $s; };
/** Does any recorded parent command line (one per CLI call) contain $needle? A log with no calls says yes. */
function parents_have(string $log, string $needle): bool {
    $lines = array_filter(explode("\n", trim($log)), fn($l) => str_contains($l, '|PARENT:'));
    if (!$lines) {
        return true;
    }
    foreach ($lines as $line) {
        if (str_contains(explode('|PARENT:', $line, 2)[1], $needle)) {
            return true;
        }
    }
    return false;
}

// ===========================================================================
T::group('Scan definitions and selection');

$defs = snyk_scan_definitions();
foreach (['sca', 'code', 'container', 'iac', 'license', 'dependencies', 'monitor'] as $k) {
    T::ok(isset($defs[$k]) && is_array($defs[$k]['args']) && $defs[$k]['args'] !== [], "{$k} has CLI arguments");
}
$allArgs = implode(' ', array_merge(...array_map(fn($d) => $d['args'] ?? [], array_values($defs))));
T::ok(!str_contains(strtolower($allArgs), 'token') && !str_contains($allArgs, '='), 'no definition carries a token or setting');
T::eq(['test'], $defs['sca']['args'], 'sca runs `snyk test`');
T::eq(['code', 'test'], $defs['code']['args'], 'code runs `snyk code test`');

$sel = snyk_select_scans('multi', 'sca,code');
T::eq(['sca', 'code'], array_keys($sel['scans']), 'multi selects the listed types');
$sel = snyk_select_scans('multi', 'sca;touch /tmp/x,code$(id),iac, license ,all');
T::eq(['iac', 'license'], array_keys($sel['scans']), 'multi drops anything that is not an exact type name (and "all")');
$sel = snyk_select_scans('multi', 'nope,;');
T::ok($sel['error'] !== null && $sel['scans'] === [], 'multi with nothing valid is an error');
$sel = snyk_select_scans('all');
T::eq(['sca', 'code'], array_keys($sel['scans']), 'legacy "all" is SCA + Code');
$sel = snyk_select_scans('rm -rf /');
T::ok(str_starts_with((string)$sel['error'], 'Invalid scan type'), 'an unknown type is refused');

T::ok(snyk_valid_scan_id('scan_65f0a1b2c3d4e'), 'uniqid scan ids are valid');
foreach (['../etc/passwd', 'a b', 'x;id', '', str_repeat('a', 65), "a\nb"] as $bad) {
    T::ok(!snyk_valid_scan_id($bad), 'scan id refused: ' . json_encode($bad));
}

// ===========================================================================
T::group('Parsing fixture output');

$r = snyk_parse_result('sca', (string)file_get_contents("$FIX/sca.json"), 1);
T::eq([4, 1, 1, 1, 1], [$r['vulns'], $r['critical'], $r['high'], $r['medium'], $r['low']], 'JSON: four vulnerabilities, one per severity');
T::eq('warning', $r['status'], 'JSON: critical/high makes the step a warning');
T::eq(false, $r['error'], 'JSON: exit 1 with findings is not an error');

$r = snyk_parse_result('sca', (string)file_get_contents("$FIX/sca.txt"), 1);
T::eq([3, 0, 1, 1, 1], [$r['vulns'], $r['critical'], $r['high'], $r['medium'], $r['low']], 'text: "found 3 issues", severities from the issue lines');
T::eq('warning', $r['status'], 'text: high finding is a warning');

$r = snyk_parse_result('code', (string)file_get_contents("$FIX/code.txt"), 1);
T::eq(false, $r['error'], 'code: exit 1 with issues is a result, not a failed scan');
T::eq([4, 0, 2, 1, 1], [$r['vulns'], $r['critical'], $r['high'], $r['medium'], $r['low']], 'code: "4 Code issues found", 2 high, 1 medium, 1 low');

$r = snyk_parse_result('sca', (string)file_get_contents("$FIX/clean.txt"), 0);
T::eq([0, 'success', 'No issues found'], [$r['vulns'], $r['status'], $r['detail']], 'clean output, exit 0: no issues');

$r = snyk_parse_result('license', (string)file_get_contents("$FIX/license.json"), 1);
T::eq(2, $r['vulns'], 'license: only entries with a licence count');
T::eq([1, 1, 0], [$r['high'], $r['medium'], $r['critical']], 'license: severities of the licence issues');
T::eq('warning', $r['status'], 'license: issues are a warning');

$r = snyk_parse_result('code', " ERROR   Unspecified Error (SNYK-CODE-0005)\n", 2);
T::ok($r['error'] && str_contains($r['detail'], 'SNYK-CODE-0005'), 'Snyk Code not enabled is an error with the code');
$r = snyk_parse_result('sca', "Authentication credentials not recognized", 2);
T::ok($r['error'] && $r['detail'] === 'Authentication credentials not recognized', 'exit 2 is an error with the message');
$r = snyk_parse_result('iac', "Could not detect supported target files in /srv", 3);
T::ok($r['error'] && $r['detail'] === 'No supported files found', 'exit 3: no supported files');
$r = snyk_parse_result('sca', '', 127);
T::ok($r['error'] && $r['detail'] === 'Exit code 127', 'a CLI that could not start is an error, never clean');
$r = snyk_parse_result('sca', "something unrecognised\n", 1);
T::ok(!$r['error'] && $r['vulns'] >= 1, 'exit 1 in an unknown format still counts as findings, never as clean');
$r = snyk_parse_result('sca', '{"vulnerabilities": "not-a-list"} trailing', 0);
T::eq(0, $r['vulns'], 'malformed JSON does not crash the parser');

T::eq('success', snyk_final_status([['error' => false, 'vulns' => 0], ['error' => false, 'vulns' => 0]]), 'all clean: success');
T::eq('warning', snyk_final_status([['error' => false, 'vulns' => 2], ['error' => true, 'vulns' => 0]]), 'findings: warning');
T::eq('warning', snyk_final_status([['error' => false, 'vulns' => 0], ['error' => true, 'vulns' => 0]]), 'one failed, one clean: warning, not error');
T::eq('error', snyk_final_status([['error' => true, 'vulns' => 0], ['error' => true, 'vulns' => 0]]), 'everything failed: error');

// ===========================================================================
T::group('Command execution keeps the token off command lines');

$run = snyk_run_cli(['test'], $TOKEN, TEST_ROOT);
$l = $stubLog();
T::eq(1, $run['rc'], 'the exit code comes back');
T::ok(str_contains($run['output'], 'found 3 issues'), 'stdout comes back');
T::ok(str_contains($l, 'ARGV:test|TOKEN:' . $TOKEN . '|'), 'the CLI receives the token in its environment');
T::ok(!parents_have($l, $TOKEN), 'the parent process command line does not contain the token');
$run = snyk_run_cli(['test', '; touch ' . $tmp . '/pwned'], $TOKEN, TEST_ROOT);
$stubLog();
T::ok(!file_exists("$tmp/pwned"), 'arguments are never interpreted by a shell');
$run = snyk_run_cli(['test'], $TOKEN, TEST_ROOT, $tmp . '/does-not-exist');
T::ok($run['rc'] !== 0, 'a missing CLI is a non-zero result');

$src = (string)file_get_contents(TEST_ROOT . '/snyk_scan_runner.php') . (string)file_get_contents(TEST_ROOT . '/security_scan.php');
T::ok(!preg_match("/SNYK_TOKEN=' *\\. *escapeshellarg|config set api=/", $src), 'no shell command line is built with the token');

// ===========================================================================
T::group('Runner end to end');

$runner = function (array $args, string $token) use ($tmp) {
    $cmd = array_merge([PHP_BINARY, TEST_ROOT . '/snyk_scan_runner.php'], $args);
    $env = getenv();
    $env['SNYK_TOKEN'] = $token;
    $p = proc_open($cmd, [1 => ['pipe', 'w'], 2 => ['pipe', 'w']], $pipes, $tmp, $env);
    $out = stream_get_contents($pipes[1]) . stream_get_contents($pipes[2]);
    fclose($pipes[1]); fclose($pipes[2]);
    return ['rc' => proc_close($p), 'out' => $out];
};
$progress = fn(string $id) => json_decode((string)@file_get_contents("/tmp/snyk_scan_{$id}.json"), true);
$lastRow = fn() => db()->query('SELECT * FROM snyk_scan_results ORDER BY id DESC LIMIT 1')->fetch(PDO::FETCH_ASSOC);

$id = 'snyktest_' . bin2hex(random_bytes(4));
$res = $runner(['multi', $id, 'sca,code,iac'], '');
$p = $progress($id);
T::ok($res['rc'] !== 0, 'without a token the runner exits non-zero');
T::ok(($p['status'] ?? '') === 'error' && str_contains($p['message'] ?? '', 'SNYK_TOKEN not configured'), 'and the progress says the token is missing');
T::eq('', $stubLog(), 'and the CLI is never started');

$res = $runner(['multi', '../../tmp/evil', 'sca'], $TOKEN);
T::ok($res['rc'] !== 0 && !file_exists('/tmp/snyk_scan_../../tmp/evil.json') && $stubLog() === '', 'a scan id with a path is refused before anything runs');

$res = $runner(['bogus', 'snyktest_' . bin2hex(random_bytes(4))], $TOKEN);
T::ok($res['rc'] !== 0 && $stubLog() === '', 'an unknown scan type runs nothing');

$before = (int)db()->query('SELECT COALESCE(MAX(id), 0) FROM snyk_scan_results')->fetchColumn();
$id = 'snyktest_' . bin2hex(random_bytes(4));
$res = $runner(['multi', $id, 'sca,code,iac'], $TOKEN);
$p = $progress($id);
$l = $stubLog();
T::eq(0, $res['rc'], 'a scan with findings exits 0');
T::eq('warning', $p['status'] ?? null, 'progress: overall warning (findings)');
T::eq(100, $p['percent'] ?? null, 'progress: 100%');
T::eq(['sca' => 'warning', 'code' => 'warning', 'iac' => 'success'], array_column($p['steps'] ?? [], 'status', 'key'), 'progress: each step\'s status');
T::ok(str_contains($p['message'] ?? '', 'Found 7 total issue(s)') && str_contains($p['message'], 'High:     3'), 'progress: summary totals (3 + 4 issues, 3 high)');
T::eq(3, substr_count($l, 'ARGV:'), 'the CLI ran three times');
T::eq(3, substr_count($l, 'TOKEN:' . $TOKEN . '|'), 'each with the token in its environment');
T::ok(substr_count($l, '|PARENT:') === 3, 'the parent command line was recorded for each call');
T::ok(!parents_have($l, $TOKEN), 'and never on the command line of the process that started it');
$row = $lastRow();
T::ok((int)$row['id'] > $before, 'a result row is stored');
T::eq(['full', 'completed', 7, 0, 3, 2, 2], [$row['scan_type'], $row['status'], (int)$row['total_vulnerabilities'], (int)$row['critical_count'],
      (int)$row['high_count'], (int)$row['medium_count'], (int)$row['low_count']], 'row: type, status and counts');
T::ok(!str_contains((string)$row['scan_output'], $TOKEN), 'the stored output does not contain the token');

$id = 'snyktest_' . bin2hex(random_bytes(4));
$res = $runner(['multi', $id, 'license'], $TOKEN);
$row = $lastRow();
T::eq(['license', 'completed', 2], [$row['scan_type'], $row['status'], (int)$row['total_vulnerabilities']], 'a single licence scan stores its own type');
$stubLog();

putenv('STUB_MODE=codeoff');
$id = 'snyktest_' . bin2hex(random_bytes(4));
$res = $runner(['multi', $id, 'code,iac'], $TOKEN);
$p = $progress($id);
T::eq('warning', $p['status'] ?? null, 'Code not enabled, IaC clean: warning, not a clean pass and not a total failure');
T::eq('completed', $lastRow()['status'], 'stored as completed (one scan ran)');
$stubLog();

putenv('STUB_MODE=authfail');
$id = 'snyktest_' . bin2hex(random_bytes(4));
$res = $runner(['multi', $id, 'sca,code'], $TOKEN);
$p = $progress($id);
$row = $lastRow();
T::eq('error', $p['status'] ?? null, 'a rejected token: every scan failed, overall error');
T::ok($res['rc'] !== 0, 'and the runner exits non-zero');
T::eq('failed', $row['status'], 'stored as failed, not as a completed scan with no findings');
T::ok(str_contains((string)$row['error_message'], 'Authentication'), 'with the reason');
putenv('STUB_MODE=');
$stubLog();

// ===========================================================================
T::group('Page: permissions, CSRF, token validation');

$csrf = str_repeat('c', 64);
function snyk_user(string $role): array {
    global $made, $csrf;
    db()->prepare('INSERT INTO users (username, password, role, is_active, totp_secret) VALUES (?, "x", ?, 1, ?)')
        ->execute(['__snyk_' . $role . bin2hex(random_bytes(3)), $role, $role === 'admin' ? 'JBSWY3DPEHPK3PXP' : null]);
    $id = $made['users'][] = (int)db()->lastInsertId();
    return ['user_id' => $id, 'username' => 'u' . $id, 'role' => $role, 'session_version' => 0, 'twofa_verified' => true,
            'login_time' => time(), 'last_activity' => time(), 'last_regenerated' => time(), 'csrf_token' => $csrf];
}
$admin = snyk_user('admin');
$tech  = snyk_user('technician');
$ro    = snyk_user('readonly');
$scanFiles = fn() => glob('/tmp/snyk_scan_scan_*.json') ?: [];

$r = call_endpoint('security_scan.php', ['method' => 'GET']);
T::ok(!str_contains($r['body'], 'Snyk Configuration'), 'logged out: the page is not rendered');
foreach (['technician' => $tech, 'readonly' => $ro] as $name => $s) {
    $r = call_endpoint('security_scan.php', ['method' => 'GET', 'session' => $s]);
    T::ok(!str_contains($r['body'], 'Snyk Configuration'), "{$name}: refused (admin only)");
    $filesBefore = $scanFiles();
    $r = call_endpoint('security_scan.php', ['method' => 'POST', 'session' => $s,
        'post' => ['csrf' => $csrf, 'action' => 'run_selected_scans', 'scan_sca' => '1']]);
    usleep(300000);
    T::ok($scanFiles() === $filesBefore && $stubLog() === '', "{$name}: cannot start a scan");
    $r = call_endpoint('security_scan.php', ['method' => 'POST', 'session' => $s,
        'post' => ['csrf' => $csrf, 'action' => 'save_api_key', 'snyk_api_key' => 'abcdefgh12345678']]);
    T::eq($envBefore, file_exists($envFile) ? file_get_contents($envFile) : null, "{$name}: cannot change the token");
}

// Admin, no token configured: the page says so and disables scanning. (SNYK_TOKEN set but empty in the
// environment wins over .env, so a developer's own token is never used here.)
putenv('SNYK_TOKEN=');
$r = call_endpoint('security_scan.php', ['method' => 'GET', 'session' => $admin]);
T::ok(str_contains($r['body'], 'Snyk Configuration'), 'admin: the page renders');
T::ok(str_contains($r['body'], 'Not Configured') && str_contains($r['body'], 'Snyk Not Connected'), 'no token: not configured');
T::ok(str_contains($r['body'], 'Please configure your Snyk API key'), 'no token: scanning is disabled with a reason');
T::ok(!str_contains($stubLog(), 'whoami'), 'no token: whoami is not called');
T::ok(str_contains($r['body'], 'aria-label="Code (SAST)"') && str_contains($r['body'], 'aria-label="Open Source (SCA)"'),
      'scan type checkboxes are named by their label (they read a missing "name" key and said "code")');

putenv('SNYK_TOKEN=' . $TOKEN);
$r = call_endpoint('security_scan.php', ['method' => 'GET', 'session' => $admin]);
$l = $stubLog();
T::ok(str_contains($r['body'], 'example-user') && str_contains($r['body'], 'Authenticated'), 'token: connected as the whoami user');
T::ok(str_contains($l, 'ARGV:whoami --experimental|TOKEN:' . $TOKEN . '|'), 'whoami gets the token in its environment');
T::ok(!parents_have($l, $TOKEN), 'and not on any command line');
T::ok(!str_contains($r['body'], $TOKEN), 'the token is never echoed into the page');

// CSRF
$filesBefore = $scanFiles();
$r = call_endpoint('security_scan.php', ['method' => 'POST', 'session' => $admin,
    'post' => ['csrf' => 'wrong', 'action' => 'run_selected_scans', 'scan_sca' => '1']]);
usleep(300000);
T::eq(403, $r['status'], 'POST without a valid CSRF token is 403');
T::ok($scanFiles() === $filesBefore, 'and starts nothing');
$r = call_endpoint('security_scan.php', ['method' => 'POST', 'session' => $admin,
    'post' => ['csrf' => 'wrong', 'action' => 'save_api_key', 'snyk_api_key' => 'abcdefgh12345678']]);
T::eq($envBefore, file_exists($envFile) ? file_get_contents($envFile) : null, 'and cannot change the token');

// Token validation: a value that would inject settings into .env is refused.
foreach (["abcdefgh12345678\nDB_NAME=opnsense_fw", 'short', 'has space 12345678', 'quote"12345678'] as $bad) {
    $r = call_endpoint('security_scan.php', ['method' => 'POST', 'session' => $admin,
        'post' => ['csrf' => $csrf, 'action' => 'save_api_key', 'snyk_api_key' => $bad]]);
    T::ok(str_contains($r['body'], 'does not look like a Snyk API token')
          && $envBefore === (file_exists($envFile) ? file_get_contents($envFile) : null), 'refused token: ' . json_encode($bad));
}
$newToken = implode('-', ['abcdef01', '2345', '6789', 'abcd', bin2hex(random_bytes(6))]);   // UUID-shaped, random per run
$r = call_endpoint('security_scan.php', ['method' => 'POST', 'session' => $admin,
    'post' => ['csrf' => $csrf, 'action' => 'save_api_key', 'snyk_api_key' => $newToken]]);
$envNow = (string)@file_get_contents($envFile);
T::eq(1, substr_count($envNow, "\nSNYK_TOKEN=" . $newToken . "\n"), 'a valid token is written to .env once');
T::eq(1, substr_count($envNow, 'SNYK_TOKEN='), 'replacing, not appending to, an earlier token');
T::ok(!str_contains($stubLog(), $newToken), 'and is not passed to any command (sudo snyk config set removed)');
if ($envBefore !== null) { file_put_contents($envFile, $envBefore); }

// Never launch a privileged installer without both authorization and CSRF.
foreach (['install_snyk', 'update_snyk'] as $operation) {
    foreach ([[$tech, $csrf], [$ro, $csrf], [$admin, 'wrong']] as [$session, $token]) {
        call_endpoint('security_scan.php', ['method' => 'POST', 'session' => $session,
            'post' => ['csrf' => $token, 'action' => $operation]]);
        T::ok(!str_contains($stubLog(), 'SUDO:'), 'unauthorized installer request cannot reach sudo');
    }
    $r = call_endpoint('security_scan.php', ['method' => 'POST', 'session' => $admin,
        'post' => ['csrf' => $csrf, 'action' => $operation]]);
    $invocation = $stubLog();
    T::ok(str_contains($invocation, 'SUDO:-n ' . TEST_ROOT . '/scripts/install_snyk.sh') &&
        !str_contains($invocation, 'SUDO:npm'), 'install and update both use the same pinned installer');
    T::ok(str_contains($r['body'], 'Snyk installation failed.'), 'a refused installation is never reported as successful');
}

// No scan type selected.
$r = call_endpoint('security_scan.php', ['method' => 'POST', 'session' => $admin, 'post' => ['csrf' => $csrf, 'action' => 'run_selected_scans']]);
T::ok(str_contains($r['body'], 'Please select at least one scan type'), 'no scan type selected: refused with a message');

// A real start from the page: the background runner finishes against the stand-in CLI.
$filesBefore = $scanFiles();
$r = call_endpoint('security_scan.php', ['method' => 'POST', 'session' => $admin,
    'post' => ['csrf' => $csrf, 'action' => 'run_selected_scans', 'scan_iac' => '1', 'scan_bogus' => '1']]);
$new = null;
for ($i = 0; $i < 100 && $new === null; $i++) {
    usleep(100000);
    foreach (array_diff($scanFiles(), $filesBefore) as $f) {
        $j = json_decode((string)file_get_contents($f), true);
        if (($j['percent'] ?? 0) === 100) { $new = $f; }
    }
}
T::ok($new !== null, 'the page starts the runner in the background and it finishes');
$j = $new ? json_decode((string)file_get_contents($new), true) : [];
T::eq(['iac'], array_column($j['steps'] ?? [], 'key'), 'only the selected, known scan type runs');
T::eq('success', $j['status'] ?? null, 'and the clean IaC result is success');
$l = $stubLog();
T::ok(str_contains($l, 'ARGV:iac test|TOKEN:' . $TOKEN . '|') && !parents_have($l, $TOKEN),
      'the background scan got the token through its environment only');

// Progress endpoint
$sid = $new ? substr(basename($new, '.json'), strlen('snyk_scan_')) : 'x';
$r = call_endpoint('snyk_scan_progress.php', ['method' => 'GET', 'get' => ['scan_id' => $sid]]);
T::ok(!str_contains($r['body'], '"steps"'), 'progress: logged out gets nothing');
foreach (['technician' => $tech, 'readonly' => $ro] as $name => $s) {   // 3.119.0: administrators only
    $r = call_endpoint('snyk_scan_progress.php', ['method' => 'GET', 'session' => $s, 'get' => ['scan_id' => $sid]]);
    T::ok(!str_contains($r['body'], '"steps"') && !str_contains($r['body'], '"status"'), "progress: a {$name} cannot read scan output");
}
$r = call_endpoint('snyk_scan_progress.php', ['method' => 'GET', 'session' => $admin, 'get' => ['scan_id' => $sid]]);
T::eq('success', $r['json']['status'] ?? null, 'progress: admin reads the result');
$r = call_endpoint('snyk_scan_progress.php', ['method' => 'GET', 'session' => $admin, 'get' => ['scan_id' => '../../etc/passwd']]);
T::eq('Invalid scan ID', $r['json']['error'] ?? null, 'progress: a path in the id is refused');
$r = call_endpoint('snyk_scan_progress.php', ['method' => 'GET', 'session' => $admin, 'get' => ['scan_id' => 'scan_doesnotexist']]);
T::eq('Scan not found', $r['json']['error'] ?? null, 'progress: an unknown id is "not found"');
if ($new) { @unlink($new); }

// 3.146.2: an authentication failure is never a clean scan, whatever the exit code (the stored 2026-07-26 scan said
// "completed, 0 vulnerabilities" while Snyk had answered 401 / SNYK-0005).
$authErr = "ERROR   Authentication error (SNYK-0005)\nAuthentication credentials not recognized, or user access is not provisioned.\nStatus:  401 Unauthorized";
foreach ([0, 1, 2] as $rcA) {
    $pa = snyk_parse_result('sca', $authErr, $rcA);
    T::ok($pa['status'] === 'error' && $pa['error'] === true && str_contains($pa['detail'], 'Authentication'), "authentication failure with exit {$rcA} is an error, not a clean scan");
}

exit(T::summary());
