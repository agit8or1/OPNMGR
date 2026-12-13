<?php
/**
 * ShellCheck gate (3.94.0). Runs ShellCheck on every tracked shell script, using each script's own shebang (CI used to
 * force `-s sh` onto bash scripts), and compares the findings with scripts/ci/shellcheck-baseline.json:
 *   - a finding count that rises for any file and code fails (exit 1);
 *   - ShellCheck failing to run, or a parse error (SC1xxx), fails (exit 2), never a silent pass;
 *   - counts that fell are reported so the baseline can be lowered (--update rewrites it).
 *
 *   php scripts/ci/shellcheck_gate.php [--shellcheck=/path/to/shellcheck] [--update]
 *
 * Excluded everywhere, with the reason:
 *   SC3043  `local` in /bin/sh: FreeBSD's sh (OPNsense, pfSense) supports it, and the agent targets FreeBSD.
 * Before 3.94.0 this step ended in `|| true` and could not fail; a malformed directive in agent.sh had also stopped
 * ShellCheck from analysing most of that file. See docs/CODE_ASSURANCE.md.
 */
if (PHP_SAPI !== 'cli') {
    exit(1);
}
$root = dirname(__DIR__, 2);
chdir($root);
$opts = getopt('', ['shellcheck::', 'update']);
$sc = $opts['shellcheck'] ?? 'shellcheck';
$baselineFile = __DIR__ . '/shellcheck-baseline.json';
$exclude = 'SC3043';

$files = array_values(array_filter(explode("\0", (string)shell_exec('git ls-files -z -- "*.sh"')),
    fn($f) => $f !== '' && !preg_match('#^(backups|vendor|node_modules)/#', $f)));
if (!$files) {
    fwrite(STDERR, "shellcheck_gate: no shell scripts found (git ls-files failed?)\n");
    exit(2);
}
$cmd = escapeshellarg($sc) . ' -S warning -e ' . $exclude . ' -f json1 ' . implode(' ', array_map('escapeshellarg', $files));
exec($cmd . ' 2>&1', $outLines, $rc);
$json = json_decode(implode("\n", $outLines), true);
if (!is_array($json) || !isset($json['comments']) || !in_array($rc, [0, 1], true)) {
    fwrite(STDERR, "shellcheck_gate: ShellCheck did not run (exit {$rc}): " . substr(implode("\n", $outLines), 0, 400) . "\n");
    exit(2);
}

$now = [];
$parse = [];
foreach ($json['comments'] as $c) {
    $key = $c['file'] . ' SC' . $c['code'];
    $now[$key] = ($now[$key] ?? 0) + 1;
    if ($c['code'] < 2000) {
        $parse[] = "{$c['file']}:{$c['line']}: SC{$c['code']} {$c['message']}";
    }
}
ksort($now);

if (isset($opts['update'])) {
    file_put_contents($baselineFile, json_encode(['_comment' => 'Existing ShellCheck findings by file and code. '
        . 'Lower these as they are fixed; CI fails when one rises. Regenerate: php scripts/ci/shellcheck_gate.php --update',
        'counts' => $now], JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES) . "\n");
    printf("baseline written: %d findings in %d file/code pairs\n", array_sum($now), count($now));
    exit($parse ? 2 : 0);
}

$base = json_decode((string)@file_get_contents($baselineFile), true)['counts'] ?? null;
if (!is_array($base)) {
    fwrite(STDERR, "shellcheck_gate: baseline missing or unreadable: {$baselineFile}\n");
    exit(2);
}
$worse = $better = [];
foreach ($now as $k => $n) {
    if ($n > ($base[$k] ?? 0)) { $worse[] = sprintf('%s: %d (baseline %d)', $k, $n, $base[$k] ?? 0); }
}
foreach ($base as $k => $n) {
    if (($now[$k] ?? 0) < $n) { $better[] = sprintf('%s: %d (baseline %d)', $k, $now[$k] ?? 0, $n); }
}
printf("ShellCheck: %d scripts, %d findings (baseline %d)\n", count($files), array_sum($now), array_sum($base));
foreach ($parse as $p) { echo "PARSE ERROR $p\n"; }
foreach ($worse as $w) { echo "NEW $w\n"; }
foreach ($better as $b) { echo "fixed $b - lower the baseline (--update)\n"; }
if ($worse) {
    echo "Run: shellcheck -S warning -e {$exclude} <file>   to see the new findings.\n";
}
exit($parse ? 2 : ($worse ? 1 : 0));
