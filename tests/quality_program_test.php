<?php
/**
 * Security and code quality program suite (3.129.0). No database. Pins:
 *   - scripts/ci/quality_metrics.php: new debt fails, unchanged debt passes, a missing baseline is an error;
 *   - scripts/ci/dependency_diff.php: added/changed/removed packages are listed, a licence off the allowlist fails,
 *     a broken lockfile is an error;
 *   - scripts/ci/audit_report.php: a skipped, cancelled or missing job is never PASS, a failure makes the report FAIL,
 *     JUnit and coverage figures are read, ExploitHound is UNAVAILABLE;
 *   - the workflows: weekly runs at the weekend, the audit report runs after every job, CodeQL is least-privilege;
 *   - the public statement (README, About page, SECURITY.md) and the standards references (AGENTS.md, CLAUDE.md);
 *     no ExploitHound claim, no scores or pass indicators on the About page, every relative README link resolves.
 */
if (PHP_SAPI !== 'cli') {
    exit(1);
}
$R = dirname(__DIR__);
$pass = $fail = 0;
$failures = [];
function check(string $name, bool $ok, string $detail = ''): void
{
    global $pass, $fail, $failures;
    if ($ok) { $pass++; echo "  ok    {$name}\n"; return; }
    $fail++; $failures[] = $name . ($detail !== '' ? " ({$detail})" : '');
    echo "  FAIL  {$name}" . ($detail !== '' ? " - {$detail}" : '') . "\n";
}
$read = fn(string $f) => (string)@file_get_contents("{$R}/{$f}");
$tmp = sys_get_temp_dir() . '/opnmgr_qp_' . getmypid();
$run = function (string $cmd, ?string &$out = null): int {
    $out = (string)shell_exec($cmd . ' 2>&1; echo "__rc=$?"');
    $rc = preg_match('/__rc=(\d+)\s*$/', $out, $m) ? (int)$m[1] : -1;
    $out = (string)preg_replace('/__rc=\d+\s*$/', '', $out);
    return $rc;
};
$git = fn(string $dir, string $args) => shell_exec('git -C ' . escapeshellarg($dir) . ' -c user.name=t -c user.email=t@example.com ' . $args . ' 2>&1');
register_shutdown_function(fn() => shell_exec('rm -rf ' . escapeshellarg($tmp)));

echo "Code quality metrics\n";
$q = "$tmp/quality";
mkdir("$q/assets/js", 0777, true);
$git($q, 'init -q');
$fn = fn(string $name, int $lines, int $ifs = 0) => "function {$name}(\$x) {\n" . str_repeat("    if (\$x === 1) { \$x++; }\n", $ifs)
    . str_repeat("    \$x = \$x + 1; // filler\n", max(0, $lines - $ifs)) . "    return \$x;\n}\n";
file_put_contents("$q/a.php", "<?php\n" . $fn('short_one', 10) . $fn('long_one', 200));
file_put_contents("$q/assets/js/app.js", "var a = 1;\n");
$git($q, 'add -A');
$qm = 'php ' . escapeshellarg("$R/scripts/ci/quality_metrics.php") . ' --root=' . escapeshellarg($q) . ' --baseline=' . escapeshellarg("$q/base.json");
check('a missing baseline is an error (exit 2), never a pass', $run($qm) === 2);
check('the baseline records the long function', $run("$qm --update") === 0
    && isset(json_decode((string)file_get_contents("$q/base.json"), true)['long_functions']['a.php long_one']));
check('unchanged code passes against its baseline', $run($qm, $o) === 0, trim($o));
file_put_contents("$q/a.php", "<?php\n" . $fn('short_one', 10) . $fn('long_one', 200) . $fn('another_long', 180));
$git($q, 'add -A');
check('a new function over the length limit fails (exit 1)', $run($qm, $o) === 1 && str_contains($o, 'a.php another_long'), trim($o));
file_put_contents("$q/a.php", "<?php\n" . $fn('short_one', 10) . $fn('long_one', 260));
check('a recorded long function that grows past the allowance fails', $run($qm, $o) === 1 && str_contains($o, 'grew to'), trim($o));
file_put_contents("$q/a.php", "<?php\n" . $fn('short_one', 10) . $fn('long_one', 210));
check('a small edit inside a recorded function passes', $run($qm, $o) === 0, trim($o));
file_put_contents("$q/a.php", "<?php\n" . $fn('short_one', 10, 40) . $fn('long_one', 200));
check('a function made too complex fails', $run($qm, $o) === 1 && str_contains($o, 'complex_functions: a.php short_one'), trim($o));
file_put_contents("$q/a.php", "<?php\n" . $fn('short_one', 10) . $fn('long_one', 100));
check('paid-down debt passes and is reported for the baseline', $run($qm, $o) === 0 && str_contains($o, 'improved'), trim($o));
$real = $run('php ' . escapeshellarg("$R/scripts/ci/quality_metrics.php"), $o);
check('the repository itself is within its recorded baseline', $real === 0, trim($o));
$base = json_decode($read('scripts/ci/quality-baseline.json'), true);
check('the recorded duplication is below the 5% target', is_array($base) && $base['duplicate_percent'] < 5.0, (string)($base['duplicate_percent'] ?? '?'));

echo "\nDependency change review\n";
$d = "$tmp/deps";
mkdir($d, 0777, true);
$git($d, 'init -q');
$lock = fn(array $pk) => json_encode(['packages' => array_map(fn($p) => ['name' => $p[0], 'version' => $p[1], 'license' => [$p[2]]], $pk), 'packages-dev' => []]);
$npm = fn(array $pk) => json_encode(['lockfileVersion' => 3, 'packages' => ['' => ['name' => 'x']] + array_combine(
    array_map(fn($p) => 'node_modules/' . $p[0], $pk), array_map(fn($p) => ['version' => $p[1], 'license' => $p[2]], $pk))]);
file_put_contents("$d/composer.lock", $lock([['acme/one', '1.0.0', 'MIT'], ['acme/gone', '2.0.0', 'MIT']]));
file_put_contents("$d/package-lock.json", $npm([['left-pad', '1.0.0', 'MIT']]));
$git($d, 'add -A');
$git($d, 'commit -qm base');
$dd = 'php ' . escapeshellarg("$R/scripts/ci/dependency_diff.php") . ' --root=' . escapeshellarg($d) . ' --base=HEAD';
check('no change: passes and says so', $run($dd, $o) === 0 && str_contains($o, ': 0 ('), trim($o));
file_put_contents("$d/composer.lock", $lock([['acme/one', '1.1.0', 'MIT'], ['acme/new', '1.0.0', 'BSD-3-Clause']]));
file_put_contents("$d/package-lock.json", $npm([['left-pad', '1.0.0', 'MIT'], ['nested/node_modules/left-pad', '0.9.0', 'ISC']]));
$rc = $run($dd . ' --summary=' . escapeshellarg("$tmp/dd.md"), $o);
check('added, changed and removed packages are listed (nested npm copies kept apart)', $rc === 0
    && str_contains($o, 'changed composer:acme/one 1.0.0 -> 1.1.0') && str_contains($o, 'added composer:acme/new')
    && str_contains($o, 'removed composer:acme/gone') && str_contains($o, 'added npm:nested/left-pad'), trim($o));
check('the summary table is written', str_contains((string)@file_get_contents("$tmp/dd.md"), '| added | `composer:acme/new`'));
file_put_contents("$d/composer.lock", $lock([['acme/one', '1.0.0', 'MIT'], ['acme/gpl', '1.0.0', 'GPL-3.0-only']]));
check('a new package with a licence off the allowlist fails', $run($dd, $o) === 1 && str_contains($o, 'REVIEW composer:acme/gpl'), trim($o));
file_put_contents("$d/composer.lock", $lock([['acme/one', '1.0.0', 'MIT'], ['acme/dual', '1.0.0', '(GPL-2.0-only OR MIT)']]));
check('a dual licence with an allowed branch passes', $run($dd, $o) === 0, trim($o));
file_put_contents("$d/composer.lock", $lock([['acme/one', '1.0.0', 'MIT'], ['acme/none', '1.0.0', '']]));
check('a new package with no licence fails', $run($dd, $o) === 1, trim($o));
file_put_contents("$d/composer.lock", 'not json');
check('an unreadable lockfile is an error (exit 2)', $run($dd) === 2);
check('a revision that is not a revision name is refused', $run('php ' . escapeshellarg("$R/scripts/ci/dependency_diff.php") . ' --base=' . escapeshellarg('x;id')) === 2);

echo "\nAudit report\n";
$needs = "$tmp/needs.json";
$ar = fn(array $n, string $extra = '') => file_put_contents($needs, json_encode($n)) !== false
    ? 'php ' . escapeshellarg("$R/scripts/ci/audit_report.php") . ' --needs=' . escapeshellarg($needs) . ' --json=' . escapeshellarg("$tmp/ar.json")
      . (str_contains($extra, '--event=') ? '' : ' --event=push') . $extra : '';
$jobs = ['php-lint', 'dependencies', 'shellcheck', 'php-compat', 'code-assurance', 'security-scanners', 'security-tests', 'coverage', 'upgrade-path', 'dependency-review'];
$all = array_fill_keys($jobs, ['result' => 'success']);
$state = fn() => json_decode((string)file_get_contents("$tmp/ar.json"), true);
$byCheck = fn(array $r) => array_column($r['checks'], 'state', 'check');
$run($ar($all));
check('every job passed: overall PASS', ($state()['overall'] ?? '') === 'PASS');
$run($ar(['coverage' => ['result' => 'skipped'], 'security-tests' => ['result' => 'cancelled']] + $all));
$s = $byCheck($state());
check('a skipped job is NOT RUN, never PASS', $s['coverage'] === 'NOT RUN');
check('a cancelled job is NOT RUN, never PASS', $s['security-tests'] === 'NOT RUN');
check('a run with a job that did not run is not PASS overall', $state()['overall'] === 'WARNING');
$partial = $all;
unset($partial['upgrade-path']);
$run($ar(['code-assurance' => ['result' => 'failure']] + $partial));
$s = $byCheck($state());
check('a job missing from the run is NOT RUN', $s['upgrade-path'] === 'NOT RUN');
check('a failed job is FAIL and the report is FAIL', $s['code-assurance'] === 'FAIL' && $state()['overall'] === 'FAIL');
check('ExploitHound is reported UNAVAILABLE, not passed', $s['exploithound'] === 'UNAVAILABLE');
mkdir("$tmp/art/test-report-security-tests", 0777, true);
mkdir("$tmp/art/code-coverage", 0777, true);
file_put_contents("$tmp/art/test-report-security-tests/junit.xml",
    '<testsuites><testsuite name="a" tests="10" failures="1" errors="0" skipped="2"/><testsuite name="b" tests="5" failures="0" errors="1" skipped="0"/></testsuites>');
file_put_contents("$tmp/art/code-coverage/coverage.json", json_encode(['collection_ok' => true, 'totals' => ['percent' => 86.2, 'lines_covered' => 862, 'lines_executable' => 1000]]));
$run($ar($all, ' --artifacts=' . escapeshellarg("$tmp/art") . ' --summary=' . escapeshellarg("$tmp/ar.md")));
$r = $state();
check('JUnit totals are summed', ($r['tests']['tests'] ?? 0) === 15 && $r['tests']['failures'] === 1 && $r['tests']['errors'] === 1 && $r['tests']['skipped'] === 2);
check('coverage is read from the coverage job', ($r['coverage']['percent'] ?? null) === 86.2);
$md = (string)@file_get_contents("$tmp/ar.md");
check('the summary has repository, version, commit and tool versions', str_contains($md, '| Version |') && str_contains($md, '| Commit |')
    && preg_match('/OSV-Scanner \d+\.\d+\.\d+/', $md) && preg_match('/PHPStan \d+\.\d+\.\d+/', $md) && preg_match('/Semgrep \d+\.\d+\.\d+/', $md));
$run($ar($all));
check('no artifacts: tests and coverage are NOT RUN, not zero', $state()['tests'] === null && $state()['coverage'] === null);
$run($ar(['dependency-review' => ['result' => 'skipped']] + $all, ' --event=push'));
check('a pull-request-only job skipped on a push is NOT APPLICABLE and the report still PASS',
    $byCheck($state())['dependency-review'] === 'NOT APPLICABLE' && $state()['overall'] === 'PASS');
$run($ar(['dependency-review' => ['result' => 'skipped']] + $all, ' --event=pull_request'));
check('the same job skipped on a pull request is NOT RUN, never PASS', $byCheck($state())['dependency-review'] === 'NOT RUN' && $state()['overall'] === 'WARNING');
$run($ar(['dependency-review' => ['result' => 'failure']] + $all, ' --event=push'));
check('a pull-request-only job that failed is FAIL whatever the event', $byCheck($state())['dependency-review'] === 'FAIL' && $state()['overall'] === 'FAIL');
$run($ar(['dependency-review' => ['result' => 'success']] + $all, ' --event=pull_request'));
check('the dependency review action version is read from ci.yml', (bool)preg_match('/dependency-review-action v\d+\.\d+\.\d+/', (string)json_encode(array_column($state()['checks'], 'tools'))));
check('an unreadable needs file is an error', $run('php ' . escapeshellarg("$R/scripts/ci/audit_report.php") . ' --needs=/nonexistent') === 2);

echo "\nWorkflows\n";
$ci = $read('.github/workflows/ci.yml');
$cq = $read('.github/workflows/codeql.yml');
$weekend = fn(string $y) => preg_match_all("/cron: '\\S+ \\S+ \\S+ \\S+ (\\S+)'/", $y, $m) && array_diff($m[1], ['0', '6']) === [];
check('ci.yml runs weekly at the weekend and on demand', $weekend($ci) && str_contains($ci, 'workflow_dispatch:'));
check('CodeQL runs weekly at the weekend and on demand', $weekend($cq) && str_contains($cq, 'workflow_dispatch:'));
check('the two weekly runs are on different days', preg_match("/cron: '\\S+ \\S+ \\S+ \\S+ (\\d)'/", $ci, $a) && preg_match("/cron: '\\S+ \\S+ \\S+ \\S+ (\\d)'/", $cq, $b) && $a[1] !== $b[1]);
preg_match('/^  audit-report:\n(.*?)(?=^  \S|\z)/ms', $ci, $aj);
preg_match_all('/^  ([a-z0-9-]+):\n/m', substr($ci, (int)strpos($ci, "\njobs:\n")), $jm);
$other = array_values(array_diff($jm[1], ['audit-report']));
preg_match('/needs: \[([^\]]*)\]/', $aj[1] ?? '', $nm);
$needed = array_map('trim', explode(',', $nm[1] ?? ''));
check('the audit report waits for every other job', $other !== [] && array_diff($other, $needed) === [], implode(', ', array_diff($other, $needed)));
check('the audit report runs whatever the other jobs did', str_contains($aj[1] ?? '', 'if: always()'));
check('every job in ci.yml is described in the audit report', array_diff($other, array_keys(array_flip(preg_match_all("/'([a-z0-9-]+)'\\s*=>\\s*\\['/", $read('scripts/ci/audit_report.php'), $km) ? $km[1] : []))) === []);
check('the quality metrics and this suite run in CI', str_contains($ci, 'php scripts/ci/quality_metrics.php') && str_contains($ci, 'php tests/quality_program_test.php'));
check('GitHub dependency review runs on pull requests only, pinned, without a write token or comment',
    (bool)preg_match("/^  dependency-review:\n(?:.*\n)*?    if: github.event_name == 'pull_request'\n(?:.*\n)*?      - uses: actions\/dependency-review-action@[0-9a-f]{40} # v[\d.]+\n(?:.*\n)*?          comment-summary-in-pr: never\n/m", $ci)
    && (bool)preg_match("/^  dependency-review:\n(?:(?!^  \S).*\n)*/m", $ci, $drj) && !str_contains($drj[0], 'permissions:'));
check('dependency changes are reviewed on pull requests', str_contains($ci, 'php scripts/ci/dependency_diff.php --base="$BASE"'));
check('CodeQL: read-only at the top, security-events write only in its job', preg_match("/^permissions:\n  contents: read\n/m", $cq)
    && substr_count($cq, 'security-events: write') === 1 && !str_contains($cq, 'pull_request_target'));
check('CodeQL covers JavaScript, Python and the workflows', str_contains($cq, 'language: [actions, javascript-typescript, python]'));

echo "\nPublic statement and standards\n";
$readme = $read('README.md');
$about = $read('about.php');
check('README has a Security & Code Quality section', str_contains($readme, "\n## Security & Code Quality\n"));
check('README links the security policy, private reporting, automated checks and standards',
    str_contains($readme, '[Security Policy](SECURITY.md)') && str_contains($readme, '/security/advisories/new')
    && str_contains($readme, 'https://github.com/agit8or1/OPNMGR/actions') && str_contains($readme, '(docs/ENGINEERING_STANDARDS.md)'));
check('README badges are live workflow badges, not static pass badges', str_contains($readme, 'actions/workflows/codeql.yml/badge.svg')
    && !preg_match('/img\.shields\.io\/badge\/[^)]*(passing|coverage|secure)/i', $readme));
foreach (['README.md' => $readme, 'about.php' => $about, 'SECURITY.md' => $read('SECURITY.md')] as $f => $text) {
    check("{$f} makes no ExploitHound claim while it is not configured", stripos($text, 'exploithound') === false);
    check("{$f} claims no certification or penetration test", !preg_match('/SOC ?2|ISO 27001|penetration test|pen ?test|vulnerability-free|certified/i', $text));
}
check('About page has the Security & Code Quality section', str_contains($about, 'Security &amp; Code Quality') && str_contains($about, 'aria-labelledby="security-quality-heading"'));
check('About page shows no scores or pass indicators', !preg_match('/\b(score|passing|\d+\s*%)/i', substr($about, (int)strpos($about, '<!-- Security & Code Quality -->'), 4000)));
check('About page links the policy, reporting, checks and repository', str_contains($about, '/blob/main/SECURITY.md') && str_contains($about, '/security/advisories/new')
    && str_contains($about, '/actions"') && str_contains($about, 'rel="noopener noreferrer"'));
check('About page stylesheet uses design tokens only', is_file("$R/assets/css/pages/about.css") && !preg_match('/#[0-9a-fA-F]{3,8}\b/', $read('assets/css/pages/about.css')));
check('SECURITY.md states the remediation targets and links the standard', str_contains($read('SECURITY.md'), 'critical within 48 hours') && str_contains($read('SECURITY.md'), 'docs/ENGINEERING_STANDARDS.md'));
check('AGENTS.md and CLAUDE.md refer to the one standard', str_contains($read('AGENTS.md'), 'single authoritative standard') && str_contains($read('CLAUDE.md'), 'docs/ENGINEERING_STANDARDS.md'));
$es = $read('docs/ENGINEERING_STANDARDS.md');
check('the standard has the OPNManager program, product requirements and release targets', str_contains($es, '## OPNManager security and code quality program')
    && str_contains($es, '### Product-specific requirements (OPNManager)') && str_contains($es, '### Release quality targets'));
check('the standard names no other project', !preg_match('/clientst0r|rem0te|pr0tect|office unbound|\bst0r\b|depl0y|m0nitor|contain3r/i', $es));
check('the recorded quality baseline matches the standard', is_array($base) && str_contains($es, sprintf('%.2f%%', $base['duplicate_percent']))
    && str_contains($es, count($base['oversized_files']) . ' files') && str_contains($es, count($base['long_functions']) . ' functions'));
$missing = [];
foreach (['README.md', 'CONTRIBUTING.md', 'SECURITY.md', 'AGENTS.md', 'CLAUDE.md', 'docs/ENGINEERING_STANDARDS.md', 'docs/TESTING.md', 'docs/RELEASE_CHECKLIST.md'] as $doc) {
    check("{$doc} exists", is_file("$R/$doc"));
    preg_match_all('/\]\(([^)#\s]+)(?:#[^)]*)?\)/', $read($doc), $lm);
    foreach ($lm[1] as $link) {
        if (preg_match('#^(https?:|mailto:)#', $link)) { continue; }
        if (!file_exists(dirname("$R/$doc") . '/' . $link)) { $missing[] = "$doc -> $link"; }
    }
}
check('every relative link in the program documents resolves', $missing === [], implode(', ', $missing));

echo "\n" . str_repeat('-', 60) . "\n";
printf("%d passed, %d failed\n", $pass, $fail);
foreach ($failures as $f) { echo "  FAILED: {$f}\n"; }
exit($fail === 0 ? 0 : 1);
