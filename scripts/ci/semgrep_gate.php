<?php
/**
 * Semgrep gate (3.128.0). Runs Semgrep's PHP rules (semgrep-rules, php/lang, from a pinned commit) on every tracked
 * first-party PHP file and compares the findings with scripts/ci/semgrep-baseline.json:
 *   - a finding count that rises for any file and rule fails (exit 1), so a new finding is reviewed before it lands;
 *   - Semgrep failing to run, or reporting errors (a file it could not parse, a rule it could not load), fails (exit 2),
 *     never a silent pass;
 *   - counts that fell are reported so the baseline can be lowered (--update rewrites it).
 * No per-file timeout (--timeout 0): with Semgrep's default, taint rules that ran out of time dropped their findings
 * without reporting an error, and the count moved between 507 and 547 from one run to the next; parallel jobs (the
 * default) still lost some (554). One job and no timeout: 640 on every run, in about three minutes.
 *
 *   php scripts/ci/semgrep_gate.php --rules=<semgrep-rules>/php/lang [--semgrep=/path/to/semgrep] [--update]
 *
 * Every finding in the baseline was reviewed on 2026-12-16; the outcome by rule, and the four real findings that were
 * fixed instead of baselined, are in docs/CODE_ASSURANCE.md ("Semgrep"). The tests/ directory is not scanned: its
 * fixtures echo request data and run commands on purpose.
 */
if (PHP_SAPI !== 'cli') {
    exit(1);
}
$root = dirname(__DIR__, 2);
chdir($root);
$opts = getopt('', ['semgrep::', 'rules:', 'update']);
$sg = $opts['semgrep'] ?? 'semgrep';
$rules = $opts['rules'] ?? '';
$baselineFile = __DIR__ . '/semgrep-baseline.json';
if ($rules === '' || !is_dir($rules)) {
    fwrite(STDERR, "semgrep_gate: --rules must name the semgrep-rules php/lang directory\n");
    exit(2);
}

$files = array_values(array_filter(explode("\0", (string)shell_exec('git ls-files -z -- "*.php"')),
    fn($f) => $f !== '' && !preg_match('#^(backups|vendor|node_modules|tests)/#', $f)));
if (!$files) {
    fwrite(STDERR, "semgrep_gate: no PHP files found (git ls-files failed?)\n");
    exit(2);
}
$cmd = escapeshellarg($sg) . ' scan --metrics=off --disable-version-check --quiet --json --jobs 1 --timeout 0 --max-memory 0 --config ' . escapeshellarg($rules)
     . ' -- ' . implode(' ', array_map('escapeshellarg', $files));
$out = (string)shell_exec($cmd . ' 2>/dev/null; echo "\n__rc=$?"');
$rc = preg_match('/\n__rc=(\d+)\s*$/', $out, $m) ? (int)$m[1] : -1;
$json = json_decode((string)preg_replace('/\n__rc=\d+\s*$/', '', $out), true);
if (!is_array($json) || !isset($json['results'], $json['errors']) || !in_array($rc, [0, 1], true)) {
    fwrite(STDERR, "semgrep_gate: Semgrep did not run (exit {$rc}): " . substr($out, 0, 400) . "\n");
    exit(2);
}
$scanned = count($json['paths']['scanned'] ?? []);
if ($scanned < count($files)) {
    fwrite(STDERR, sprintf("semgrep_gate: Semgrep scanned %d of %d files\n", $scanned, count($files)));
    exit(2);
}

$now = [];
$lines = [];
foreach ($json['results'] as $r) {
    $rule = (string)preg_replace('/^.*\./', '', (string)$r['check_id']);
    $key = $r['path'] . ' ' . $rule;
    $now[$key] = ($now[$key] ?? 0) + 1;
    $lines[$key][] = (int)($r['start']['line'] ?? 0);
}
ksort($now);
$errors = array_map(fn($e) => ($e['path'] ?? '') . ': ' . ($e['type'] ?? '') . ' ' . substr((string)($e['message'] ?? ''), 0, 200), $json['errors']);

if (isset($opts['update'])) {
    file_put_contents($baselineFile, json_encode(['_comment' => 'Reviewed Semgrep findings (php/lang rules) by file and rule. '
        . 'Every one was triaged; the outcome by rule is in docs/CODE_ASSURANCE.md (Semgrep). Lower these as they are fixed; '
        . 'CI fails when one rises. Regenerate: php scripts/ci/semgrep_gate.php --rules=<dir> --update',
        'counts' => $now], JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES) . "\n");
    printf("baseline written: %d findings in %d file/rule pairs\n", array_sum($now), count($now));
    exit($errors ? 2 : 0);
}

$base = json_decode((string)@file_get_contents($baselineFile), true)['counts'] ?? null;
if (!is_array($base)) {
    fwrite(STDERR, "semgrep_gate: baseline missing or unreadable: {$baselineFile}\n");
    exit(2);
}
$worse = $better = [];
foreach ($now as $k => $n) {
    if ($n > ($base[$k] ?? 0)) { $worse[] = sprintf('%s: %d (baseline %d) at lines %s', $k, $n, $base[$k] ?? 0, implode(', ', $lines[$k])); }
}
foreach ($base as $k => $n) {
    if (($now[$k] ?? 0) < $n) { $better[] = sprintf('%s: %d (baseline %d)', $k, $now[$k] ?? 0, $n); }
}
printf("Semgrep: %d files, %d findings (baseline %d)\n", count($files), array_sum($now), array_sum($base));
foreach ($errors as $e) { echo "ERROR $e\n"; }
foreach ($worse as $w) { echo "NEW $w\n"; }
foreach ($better as $b) { echo "fixed $b - lower the baseline (--update)\n"; }
if ($worse) {
    echo "Run: semgrep scan --config <semgrep-rules>/php/lang <file>   to see the new findings, then fix them or review them\n"
       . "and record the outcome in docs/CODE_ASSURANCE.md before raising the baseline.\n";
}
exit($errors ? 2 : ($worse ? 1 : 0));
