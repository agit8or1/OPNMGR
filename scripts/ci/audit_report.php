<?php
/**
 * CI audit report (3.129.0, docs/ENGINEERING_STANDARDS.md "Reporting"). Runs last in the CI workflow, after every other
 * job whatever their outcome, and writes one human-readable report (the job summary) and one machine-readable report
 * (audit-report.json, uploaded as an artifact): repository, version, commit, date, each check with its tools and
 * versions and its state, test counts from the JUnit reports, code coverage, and what did not run.
 *
 * States: PASS, FAIL, WARNING, NOT RUN, NOT APPLICABLE, UNAVAILABLE. A job that was skipped, cancelled or did not report
 * is never PASS; the report's overall state is PASS only when every required check passed.
 *
 *   php scripts/ci/audit_report.php --needs=<file with toJSON(needs)> [--artifacts=<dir>] [--event=<name>]
 *       [--json=<file>] [--summary=<file>] [--root=<dir>]
 *
 * Exit status is 0: the jobs themselves decide the workflow's result; this only reports. Exit 2 if --needs is unreadable.
 */
if (PHP_SAPI !== 'cli') {
    exit(1);
}
$opts = getopt('', ['needs:', 'artifacts:', 'event:', 'json:', 'summary:', 'root:']);
$root = rtrim($opts['root'] ?? dirname(__DIR__, 2), '/');
$needs = json_decode((string)@file_get_contents($opts['needs'] ?? ''), true);
if (!is_array($needs)) {
    fwrite(STDERR, "audit_report: --needs must name a file holding toJSON(needs)\n");
    exit(2);
}
$event = $opts['event'] ?? (getenv('GITHUB_EVENT_NAME') ?: 'unknown');
$art = rtrim($opts['artifacts'] ?? '', '/');
$ci = (string)@file_get_contents("$root/.github/workflows/ci.yml");
$v = fn(string $re) => preg_match($re, $ci, $m) ? $m[1] : 'unknown';
$semgrep = preg_match('/^semgrep==(\S+)/m', (string)@file_get_contents("$root/scripts/ci/semgrep-requirements.txt"), $m) ? $m[1] : 'unknown';
$lock = json_decode((string)@file_get_contents("$root/package-lock.json"), true);
$eslint = $lock['packages']['node_modules/eslint']['version'] ?? 'unknown';

// Every job in ci.yml, what it covers, and its tools. A job missing from `needs` is reported as NOT RUN.
$checks = [
    'php-lint'          => ['PHP syntax, version references, roadmap reconciliation', 'PHP ' . $v("/php-version: '([\\d.]+)'/")],
    'php-compat'        => ['PHP compatibility (8.1, 8.2, 8.4, 8.5)', 'php -l'],
    'dependencies'      => ['Composer validate and audit, reproducible lockfile installs', 'Composer audit, npm ci'],
    'shellcheck'        => ['Shell scripts and the agent', 'ShellCheck ' . $v('#shellcheck/releases/download/v([\d.]+)/#')],
    'code-assurance'    => ['Static analysis, lint, workflow validation, secret scan, code quality metrics, SBOM',
                            'PHPStan ' . $v('#phpstan/releases/download/([\d.]+)/#') . ', ESLint ' . $eslint . ', actionlint '
                            . $v('#actionlint_([\d.]+)_#') . ', Gitleaks ' . $v('#gitleaks_([\d.]+)_#') . ', CycloneDX 1.5'],
    'security-scanners' => ['Dependency CVEs, dependency change review, security code analysis',
                            'OSV-Scanner ' . $v('#osv-scanner/releases/download/v([\d.]+)/#') . ', Semgrep ' . $semgrep],
    'security-tests'    => ['Security, regression and integration suites on a test database', 'PHP suites, MariaDB 10.11'],
    'coverage'          => ['Line coverage of the suites', 'pcov'],
    'upgrade-path'      => ['Upgrade from the previous schema, migrations, suites after upgrade', 'PHP suites, MariaDB 10.11'],
    'dependency-review' => ['Vulnerabilities in the dependencies a pull request adds or changes (GitHub advisories)',
                            'actions/dependency-review-action ' . $v('#dependency-review-action@[0-9a-f]{40} \# (v[\d.]+)#')],
];
// Jobs that only run for a pull request: on any other event they do not apply, so their skip is not a gap.
$prOnly = ['dependency-review'];
$map = ['success' => 'PASS', 'failure' => 'FAIL', 'cancelled' => 'NOT RUN', 'skipped' => 'NOT RUN'];
$rows = [];
foreach ($checks as $job => [$what, $tools]) {
    $result = $needs[$job]['result'] ?? null;
    $state = $result === null ? 'NOT RUN' : ($map[$result] ?? 'NOT RUN');
    if (in_array($job, $prOnly, true) && $event !== 'pull_request' && $result !== 'failure') {
        $state = 'NOT APPLICABLE';
    }
    $rows[] = ['check' => $job, 'covers' => $what, 'tools' => $tools, 'state' => $state, 'result' => $result ?? 'missing'];
}
foreach (array_diff(array_keys($needs), array_keys($checks)) as $job) {
    $result = $needs[$job]['result'] ?? 'missing';
    $rows[] = ['check' => $job, 'covers' => 'Not described in audit_report.php', 'tools' => 'unknown',
               'state' => $map[$result] ?? 'NOT RUN', 'result' => $result];
}
// Checks that live outside this workflow, stated so a reader never assumes they ran here.
$rows[] = ['check' => 'codeql', 'covers' => 'JavaScript, Python and workflow code analysis', 'tools' => 'CodeQL',
           'state' => 'NOT APPLICABLE', 'result' => 'separate workflow (codeql.yml); see its own run'];
$rows[] = ['check' => 'exploithound', 'covers' => 'Independent repository analysis', 'tools' => 'ExploitHound',
           'state' => 'UNAVAILABLE', 'result' => 'not configured for this repository'];
$rows[] = ['check' => 'performance-benchmarks', 'covers' => 'Timed benchmarks', 'tools' => 'none',
           'state' => 'NOT APPLICABLE', 'result' => 'statement-count ceilings run in security-tests (performance suites); no timing benchmarks'];

// Test counts from the JUnit reports the test jobs upload; coverage from the coverage job.
$tests = ['suites' => 0, 'tests' => 0, 'failures' => 0, 'errors' => 0, 'skipped' => 0, 'reports' => []];
foreach ($art !== '' ? (glob("$art/*/*.xml") ?: []) : [] as $xmlFile) {
    $x = @simplexml_load_file($xmlFile);
    if ($x === false) { continue; }
    $tests['reports'][] = basename($xmlFile);
    foreach ($x->xpath('//testsuite') ?: [] as $s) {
        $tests['suites']++;
        foreach (['tests', 'failures', 'errors', 'skipped'] as $a) { $tests[$a] += (int)$s[$a]; }
    }
}
$coverage = null;
foreach ($art !== '' ? (glob("$art/*/coverage.json") ?: []) : [] as $f) {
    $c = json_decode((string)file_get_contents($f), true);
    if (isset($c['totals']['percent'])) {
        $coverage = ['percent' => $c['totals']['percent'], 'lines_covered' => $c['totals']['lines_covered'],
                     'lines_executable' => $c['totals']['lines_executable'], 'collection_ok' => (bool)($c['collection_ok'] ?? false)];
    }
}
$sbom = $art !== '' && glob("$art/*/*.cdx.json");

$required = array_filter($rows, fn($r) => isset($checks[$r['check']]) && $r['state'] !== 'NOT APPLICABLE');
$overall = array_filter($required, fn($r) => $r['state'] === 'FAIL') ? 'FAIL'
    : (array_filter($required, fn($r) => $r['state'] !== 'PASS') ? 'WARNING' : 'PASS');
$version = trim((string)@file_get_contents("$root/VERSION"));
$report = [
    'repository' => getenv('GITHUB_REPOSITORY') ?: basename($root),
    'version'    => $version,
    'commit'     => getenv('GITHUB_SHA') ?: trim((string)shell_exec('git -C ' . escapeshellarg($root) . ' rev-parse HEAD 2>/dev/null')),
    'event'      => $event,
    'run'        => getenv('GITHUB_RUN_ID') ?: null,
    'date'       => gmdate('Y-m-d\TH:i:s\Z'),
    'overall'    => $overall,
    'checks'     => $rows,
    'tests'      => $tests['reports'] ? $tests : null,
    'coverage'   => $coverage,
    'sbom'       => $sbom ? 'generated (artifact sbom-cyclonedx)' : 'not found',
    'not_run'    => array_values(array_map(fn($r) => $r['check'], array_filter($rows, fn($r) => in_array($r['state'], ['NOT RUN', 'UNAVAILABLE'], true)))),
    'limitations' => [
        'Test counts cover the suites that write JUnit reports (security-tests, upgrade-path); other jobs report pass or fail only.',
        'Coverage is line coverage of application PHP loaded by the suites; JavaScript and the agent shell scripts are not measured.',
        'CodeQL runs in its own workflow and is not part of this report.',
        'ExploitHound is not configured.',
    ],
];
if (isset($opts['json'])) {
    file_put_contents($opts['json'], json_encode($report, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES) . "\n");
}
$md = "## Audit report: {$overall}\n\n"
    . "| | |\n|---|---|\n"
    . "| Repository | {$report['repository']} |\n| Version | {$version} |\n| Commit | `{$report['commit']}` |\n"
    . "| Event | {$event} |\n| Date (UTC) | {$report['date']} |\n\n"
    . "| Check | State | Covers | Tools |\n|---|---|---|---|\n";
foreach ($rows as $r) { $md .= "| {$r['check']} | **{$r['state']}** | {$r['covers']} | {$r['tools']} |\n"; }
$md .= "\n**Tests:** " . ($report['tests']
        ? sprintf('%d checks in %d suites: %d passed, %d failed, %d errors, %d skipped (JUnit: %s)', $tests['tests'], $tests['suites'],
            $tests['tests'] - $tests['failures'] - $tests['errors'] - $tests['skipped'], $tests['failures'], $tests['errors'], $tests['skipped'],
            implode(', ', $tests['reports']))
        : 'NOT RUN (no JUnit report found)') . "\n\n"
    . "**Coverage:** " . ($coverage ? sprintf('%.1f%% of %d executable lines%s', $coverage['percent'], $coverage['lines_executable'],
            $coverage['collection_ok'] ? '' : ' (collection reported errors: WARNING)') : 'NOT RUN (no coverage report found)') . "\n\n"
    . "**SBOM:** {$report['sbom']}\n\n"
    . "**Did not run:** " . ($report['not_run'] ? implode(', ', $report['not_run']) : 'nothing') . "\n\n"
    . "**Limitations:**\n" . implode("\n", array_map(fn($l) => "- $l", $report['limitations'])) . "\n";
if (isset($opts['summary'])) {
    file_put_contents($opts['summary'], $md, FILE_APPEND);
} else {
    echo $md;
}
exit(0);
