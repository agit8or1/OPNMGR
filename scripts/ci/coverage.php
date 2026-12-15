<?php
/**
 * Code coverage for the PHP test suites (CI job "Code coverage"; docs/CODE_ASSURANCE.md).
 *
 *   php scripts/ci/coverage.php run    --out=DIR [--job=security-tests] [--suites=tests/a_test.php,...] [--extension=/path/pcov.so]
 *   php scripts/ci/coverage.php report --data=DIR [--json=FILE] [--summary=FILE]
 *
 * run: runs every suite the named job of .github/workflows/ci.yml runs (the literal `php tests/<x>_test.php`
 * lines, in order), each with an extra ini directory in PHP_INI_SCAN_DIR that enables pcov and prepends
 * scripts/ci/coverage_prepend.php. Every PHP process a suite starts inherits that, so endpoint subprocesses are
 * measured too. Then writes the report. A failing suite is reported, not hidden, but does not fail this command:
 * the suites are gated by the job that owns them. The command fails when no coverage data was recorded (pcov
 * missing, prepend not loaded), so a broken setup never reports 0% or 100% as if it were a measurement.
 *
 * report: merges the per-process files (a line counts as covered if any process executed it) and writes a JSON
 * report and a Markdown summary. Coverage is of the files the suites loaded; tracked application PHP files that no
 * suite loaded are listed and counted separately, because their executable lines are unknown without loading them.
 */

const ROOT = __DIR__ . '/../..';

function cov_opt(array $argv, string $name, ?string $default = null): ?string {
    foreach ($argv as $a) {
        if (str_starts_with($a, "--{$name}=")) {
            return substr($a, strlen($name) + 3);
        }
    }
    return $default;
}

/** Suites a ci.yml job runs, from its literal `php tests/<x>_test.php` lines, comments excluded. */
function cov_ci_job_suites(string $ciFile, string $job): array {
    $lines = file($ciFile, FILE_IGNORE_NEW_LINES) ?: [];
    $in = false;
    $suites = [];
    foreach ($lines as $line) {
        if (preg_match('/^  ([A-Za-z0-9_-]+):\s*$/', $line, $m)) {
            $in = $m[1] === $job;
            continue;
        }
        if (!$in || preg_match('/^\s*#/', $line)) {
            continue;
        }
        if (preg_match_all('#\bphp (tests/[A-Za-z0-9_]+_test\.php)\b#', $line, $mm)) {
            foreach ($mm[1] as $s) {
                $suites[$s] = true;
            }
        }
    }
    return array_keys($suites);
}

function cov_run_suites(array $argv): int {
    $out = cov_opt($argv, 'out');
    if (!$out) {
        fwrite(STDERR, "--out=DIR is required\n");
        return 2;
    }
    $root = realpath(ROOT);
    $data = "$out/data";
    $ini  = "$out/ini";
    @mkdir($data, 0700, true);
    @mkdir($ini, 0700, true);

    $suiteOpt = cov_opt($argv, 'suites');
    $suites = $suiteOpt !== null ? array_values(array_filter(explode(',', $suiteOpt)))
                                 : cov_ci_job_suites("$root/.github/workflows/ci.yml", cov_opt($argv, 'job', 'security-tests'));
    if (!$suites) {
        fwrite(STDERR, "no suites found\n");
        return 2;
    }

    $iniText = '';
    if ($ext = cov_opt($argv, 'extension')) {
        $iniText .= "extension={$ext}\n";
    }
    $iniText .= "pcov.enabled=1\n"
        . "pcov.directory={$root}\n"
        . 'pcov.exclude="~/(vendor|tests|node_modules)/~"' . "\n"
        . "auto_prepend_file={$root}/scripts/ci/coverage_prepend.php\n";
    file_put_contents("$ini/zz-opnmgr-coverage.ini", $iniText);

    // A leading path separator keeps PHP's compiled-in scan directory (the extensions setup-php enabled) and adds ours.
    $scan = getenv('PHP_INI_SCAN_DIR');
    $env = getenv();
    $env['PHP_INI_SCAN_DIR'] = ($scan !== false && $scan !== '' ? $scan : '') . PATH_SEPARATOR . $ini;
    $env['OPNMGR_COVERAGE_DIR'] = $data;

    $check = proc_open([PHP_BINARY, '-r', 'echo extension_loaded("pcov") ? "pcov" : "none";'], [1 => ['pipe', 'w']], $p, $root, $env);
    $loaded = stream_get_contents($p[1]); fclose($p[1]); proc_close($check);
    if ($loaded !== 'pcov') {
        fwrite(STDERR, "pcov is not loaded in child PHP processes - refusing to report coverage\n");
        return 2;
    }

    $results = [];
    foreach ($suites as $suite) {
        echo "\n=== {$suite}\n";
        $t = microtime(true);
        $proc = proc_open([PHP_BINARY, $suite], [1 => STDOUT, 2 => STDERR], $pipes, $root, $env);
        $rc = is_resource($proc) ? proc_close($proc) : 127;
        $results[] = ['suite' => $suite, 'rc' => $rc, 'seconds' => round(microtime(true) - $t, 1)];
        echo "=== {$suite}: " . ($rc === 0 ? 'passed' : "FAILED (exit {$rc})") . "\n";
    }
    file_put_contents("$out/suites.json", json_encode($results, JSON_PRETTY_PRINT));

    return cov_report(array_merge($argv, ["--data={$data}", "--suites-file={$out}/suites.json"]));
}

function cov_report(array $argv): int {
    $dataDir = cov_opt($argv, 'data');
    if (!$dataDir || !is_dir($dataDir)) {
        fwrite(STDERR, "--data=DIR is required\n");
        return 2;
    }
    $merged = [];
    $processes = 0;
    foreach (glob("$dataDir/*.json") ?: [] as $f) {
        $d = json_decode((string)file_get_contents($f), true);
        if (!is_array($d)) {
            continue;
        }
        $processes++;
        foreach ($d as $file => $lines) {
            foreach ($lines as $line => $hit) {
                $merged[$file][$line] = max($merged[$file][$line] ?? -1, (int)$hit);
            }
        }
    }
    if ($processes === 0 || !$merged) {
        fwrite(STDERR, "no coverage data in {$dataDir} - the prepend file did not run\n");
        return 2;
    }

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
    $tracked = [];
    exec('git -C ' . escapeshellarg(realpath(ROOT)) . " ls-files -z -- '*.php'", $o);
    foreach (explode("\0", implode("\n", $o)) as $f) {
        $f = trim($f);
        if ($f !== '' && !preg_match('#^(vendor|tests|backups|plugin|agent|scripts/ci|node_modules|\.archive)/#', $f)) {
            $tracked[$f] = true;
        }
    }
    $unloaded = array_values(array_diff(array_keys($tracked), array_keys($merged)));
    sort($unloaded);

    $suites = [];
    if (($sf = cov_opt($argv, 'suites-file')) && is_file($sf)) {
        $suites = json_decode((string)file_get_contents($sf), true) ?: [];
    }
    $failed = array_values(array_filter($suites, fn($s) => $s['rc'] !== 0));

    $report = [
        'tool'     => 'pcov ' . (phpversion('pcov') ?: ''),
        'php'      => PHP_VERSION,
        'measured' => 'line coverage of application PHP files loaded by the suites, merged across ' . $processes . ' PHP processes',
        'totals'   => [
            'lines_executable' => $tot['executable'],
            'lines_covered'    => $tot['covered'],
            'percent'          => $tot['executable'] ? round(100 * $tot['covered'] / $tot['executable'], 1) : 0.0,
            'files_loaded'     => count($merged),
            'files_tracked'    => count($tracked),
            'files_unloaded'   => count($unloaded),
        ],
        'suites'      => $suites,
        'directories' => $dirs,
        'files'       => $files,
        'unloaded'    => $unloaded,
    ];
    $json = cov_opt($argv, 'json', "$dataDir/../coverage.json");
    file_put_contents($json, json_encode($report, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES));

    $t = $report['totals'];
    $md  = "## Code coverage (pcov)\n\n";
    $md .= sprintf("**%.1f%%** of executable lines in the %d application PHP files the suites loaded (%d of %d lines).\n\n",
        $t['percent'], $t['files_loaded'], $t['lines_covered'], $t['lines_executable']);
    $md .= sprintf("%d of %d tracked application PHP files were never loaded by any suite; they are not in the percentage "
        . "(listed in the JSON report).\n\n", $t['files_unloaded'], $t['files_tracked']);
    if ($suites) {
        $md .= sprintf("Suites: %d run, %d failed under coverage%s.\n\n", count($suites), count($failed),
            $failed ? ' (' . implode(', ', array_map(fn($s) => basename($s['suite']) . " exit {$s['rc']}", $failed)) . ')' : '');
    }
    $md .= "| Directory | Files | Lines | Covered |\n|---|---:|---:|---:|\n";
    foreach ($dirs as $name => $d) {
        $md .= sprintf("| `%s` | %d | %d | %.1f%% |\n", $name, $d['files'], $d['executable'], $d['percent']);
    }
    $big = array_filter($files, fn($f) => $f['executable'] >= 50);
    uasort($big, fn($a, $b) => [$a['percent'], -$a['executable']] <=> [$b['percent'], -$b['executable']]);
    $md .= "\n<details><summary>Least covered loaded files (50+ executable lines)</summary>\n\n| File | Lines | Covered |\n|---|---:|---:|\n";
    foreach (array_slice($big, 0, 25, true) as $name => $f) {
        $md .= sprintf("| `%s` | %d | %.1f%% |\n", $name, $f['executable'], $f['percent']);
    }
    $md .= "\n</details>\n";

    if ($summary = cov_opt($argv, 'summary')) {
        file_put_contents($summary, $md, FILE_APPEND);
    }
    echo "\n" . $md;
    return 0;
}

$cmd = $argv[1] ?? '';
exit(match ($cmd) {
    'run'    => cov_run_suites(array_slice($argv, 2)),
    'report' => cov_report(array_slice($argv, 2)),
    default  => (function () { fwrite(STDERR, "usage: coverage.php run|report ...\n"); return 2; })(),
});
