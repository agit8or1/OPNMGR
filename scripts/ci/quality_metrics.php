<?php
/**
 * Code quality metrics gate (3.129.0, docs/ENGINEERING_STANDARDS.md "Code quality and performance"). Measures the
 * first-party PHP and JavaScript and compares the result with scripts/ci/quality-baseline.json, so existing debt is
 * recorded and new development cannot add to it:
 *   - oversized files: more than FILE_LINES lines;
 *   - long functions: a named PHP function or method longer than FUNC_LINES lines;
 *   - complex functions: a named PHP function or method with cyclomatic complexity above FUNC_COMPLEXITY;
 *   - duplicated code: the share of significant lines inside a run of DUP_WINDOW normalised lines that appears more
 *     than once (PHP and JavaScript, first-party only);
 *   - browser bundle: bytes of first-party JavaScript and CSS under assets/ and js/ (vendored libraries excluded).
 *
 * Exit 1 when a file or function crosses a limit that it was not already over, when a baselined one grows by more than
 * GROWTH_LINES lines or GROWTH_PCT (whichever is larger), when complexity rises, when duplication rises by more than
 * DUP_SLACK percentage points, or when the bundle grows by more than BUNDLE_SLACK. Exit 2 when nothing could be
 * measured. Improvements are reported so the baseline can be lowered.
 *
 *   php scripts/ci/quality_metrics.php [--update] [--summary=<file>] [--json=<file>] [--root=<dir>] [--baseline=<file>]
 */
if (PHP_SAPI !== 'cli') {
    exit(1);
}
const FILE_LINES = 1000;
const FUNC_LINES = 150;
const FUNC_COMPLEXITY = 30;
const DUP_WINDOW = 6;
const DUP_SLACK = 0.25;
const GROWTH_LINES = 25;
const GROWTH_PCT = 0.05;
const BUNDLE_SLACK = 0.10;

$opts = getopt('', ['update', 'summary:', 'json:', 'root:', 'baseline:']);
$root = rtrim($opts['root'] ?? dirname(__DIR__, 2), '/');
$baselineFile = $opts['baseline'] ?? __DIR__ . '/quality-baseline.json';
chdir($root);

/** Tracked first-party sources. */
function qm_files(): array
{
    $out = (string)shell_exec('git ls-files -z -- "*.php" "*.js" "*.css" 2>/dev/null');
    return array_values(array_filter(explode("\0", $out), fn($f) => $f !== '' && is_file($f)
        && !preg_match('#(^|/)(vendor|node_modules|backups|tests|\.archive|\.claude|downloads|lib)/|\.min\.(js|css)$#', $f)));
}

/** Index of the first token at or after $j that is not whitespace. */
function qm_skip_ws(array $tokens, int $j): int
{
    while (isset($tokens[$j]) && is_array($tokens[$j]) && $tokens[$j][0] === T_WHITESPACE) { $j++; }
    return $j;
}

/** The token at $j is a T_STRING name. */
function qm_is_name(array $tokens, int $j): bool
{
    return isset($tokens[$j]) && is_array($tokens[$j]) && $tokens[$j][0] === T_STRING;
}

/** Last line and cyclomatic complexity of the body that opens at token $k. */
function qm_body(array $tokens, int $k, int $start): array
{
    static $branches = [T_IF, T_ELSEIF, T_FOR, T_FOREACH, T_WHILE, T_CASE, T_CATCH, T_BOOLEAN_AND, T_BOOLEAN_OR,
        T_LOGICAL_AND, T_LOGICAL_OR, T_COALESCE];
    $depth = 0;
    $cc = 1;
    $end = $start;
    for ($n = count($tokens); $k < $n; $k++) {
        $x = $tokens[$k];
        if (!is_array($x)) {
            $depth += $x === '{' ? 1 : ($x === '}' ? -1 : 0);
            $cc += $x === '?' ? 1 : 0;
            if ($depth === 0 && $x === '}') { break; }
            continue;
        }
        $depth += in_array($x[0], [T_CURLY_OPEN, T_DOLLAR_OPEN_CURLY_BRACES], true) ? 1 : 0;
        $cc += in_array($x[0], $branches, true) ? 1 : 0;
        $end = $x[2] + substr_count($x[1], "\n");
    }
    return [$end, $cc];
}

/** Named PHP functions and methods: name => [start, end, complexity]. Closures and abstract methods are skipped. */
function qm_php_functions(string $code): array
{
    $tokens = @token_get_all($code);
    $found = [];
    $class = '';
    $classDepth = -1;
    $depth = 0;
    foreach ($tokens as $i => $t) {
        if (!is_array($t)) {
            $depth += $t === '{' ? 1 : ($t === '}' ? -1 : 0);
            if ($t === '}' && $depth === $classDepth) { $class = ''; $classDepth = -1; }
            continue;
        }
        $depth += in_array($t[0], [T_CURLY_OPEN, T_DOLLAR_OPEN_CURLY_BRACES], true) ? 1 : 0;
        $j = qm_skip_ws($tokens, $i + 1);
        if (in_array($t[0], [T_CLASS, T_TRAIT, T_INTERFACE, T_ENUM], true) && qm_is_name($tokens, $j)) {
            [$class, $classDepth] = [$tokens[$j][1], $depth];
            continue;
        }
        if ($t[0] !== T_FUNCTION) { continue; }
        $j = ($tokens[$j] ?? null) === '&' ? qm_skip_ws($tokens, $j + 1) : $j;
        if (!qm_is_name($tokens, $j)) { continue; } // closure
        for ($k = $j; isset($tokens[$k]) && $tokens[$k] !== '{' && $tokens[$k] !== ';'; $k++);
        if (($tokens[$k] ?? ';') === ';') { continue; } // abstract or interface method
        $name = ($class !== '' ? $class . '::' : '') . $tokens[$j][1];
        $key = $name;
        for ($s = 2; isset($found[$key]); $s++) { $key = "{$name}#{$s}"; } // same name in two branches of one file
        $found[$key] = [$t[2], ...qm_body($tokens, $k, $t[2])];
    }
    return $found;
}

/** Lines that count for duplication: trimmed, whitespace collapsed, without comments and lone punctuation. */
function qm_significant(string $code): array
{
    $out = [];
    foreach (preg_split('/\R/', $code) as $line) {
        $l = preg_replace('/\s+/', ' ', trim($line));
        if ($l === '' || preg_match('#^(//|\#|/?\*|\*/)#', $l) || preg_match('/^[\s{}()\[\];,<>?php\/\-:]*$/', $l) || strlen($l) < 4) {
            continue;
        }
        $out[] = $l;
    }
    return $out;
}

$files = qm_files();
if (!$files) {
    fwrite(STDERR, "quality_metrics: no source files found (git ls-files failed?)\n");
    exit(2);
}

$oversized = $long = $complex = [];
$windows = [];
$sig = [];
$bundle = 0;
$phpCount = $jsCount = 0;
$totalLines = 0;
foreach ($files as $f) {
    $code = (string)file_get_contents($f);
    if (str_ends_with($f, '.css')) {
        if (preg_match('#^(assets|js)/#', $f)) { $bundle += strlen($code); }
        continue;
    }
    $lines = substr_count($code, "\n") + 1;
    $totalLines += $lines;
    if ($lines > FILE_LINES) { $oversized[$f] = $lines; }
    if (str_ends_with($f, '.js')) {
        $jsCount++;
        if (preg_match('#^(assets|js)/#', $f)) { $bundle += strlen($code); }
    } else {
        $phpCount++;
        foreach (qm_php_functions($code) as $name => [$s, $e, $cc]) {
            $len = $e - $s + 1;
            if ($len > FUNC_LINES) { $long["$f $name"] = $len; }
            if ($cc > FUNC_COMPLEXITY) { $complex["$f $name"] = $cc; }
        }
    }
    $sig[$f] = qm_significant($code);
    for ($i = 0, $c = count($sig[$f]) - DUP_WINDOW + 1; $i < $c; $i++) {
        $windows[hash('xxh128', implode("\n", array_slice($sig[$f], $i, DUP_WINDOW)))][] = [$f, $i];
    }
}
$dupLines = [];
foreach ($windows as $occ) {
    if (count($occ) < 2) { continue; }
    foreach ($occ as [$f, $i]) {
        for ($k = 0; $k < DUP_WINDOW; $k++) { $dupLines[$f][$i + $k] = true; }
    }
}
$sigTotal = array_sum(array_map('count', $sig));
$dupTotal = array_sum(array_map('count', $dupLines));
$dupPct = $sigTotal ? round(100 * $dupTotal / $sigTotal, 2) : 0.0;
ksort($oversized); ksort($long); ksort($complex);

$now = [
    'limits' => ['file_lines' => FILE_LINES, 'function_lines' => FUNC_LINES, 'function_complexity' => FUNC_COMPLEXITY, 'duplicate_window' => DUP_WINDOW],
    'files' => ['php' => $phpCount, 'js' => $jsCount, 'lines' => $totalLines],
    'duplicate_percent' => $dupPct,
    'bundle_bytes' => $bundle,
    'oversized_files' => $oversized,
    'long_functions' => $long,
    'complex_functions' => $complex,
];
if (isset($opts['json'])) {
    file_put_contents($opts['json'], json_encode($now, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES) . "\n");
}
if (isset($opts['update'])) {
    $now['_comment'] = 'Recorded code quality debt (scripts/ci/quality_metrics.php). Lower it as it is paid down; CI fails when it rises. '
        . 'Regenerate only after review: php scripts/ci/quality_metrics.php --update';
    file_put_contents($baselineFile, json_encode($now, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES) . "\n");
    printf("baseline written: %d oversized files, %d long functions, %d complex functions, %.2f%% duplicated, %d bundle bytes\n",
        count($oversized), count($long), count($complex), $dupPct, $bundle);
    exit(0);
}

$base = json_decode((string)@file_get_contents($baselineFile), true);
if (!is_array($base) || !isset($base['oversized_files'], $base['long_functions'], $base['complex_functions'], $base['duplicate_percent'], $base['bundle_bytes'])) {
    fwrite(STDERR, "quality_metrics: baseline missing or unreadable: {$baselineFile}\n");
    exit(2);
}
$worse = $better = [];
$grew = fn(int $n, int $b) => $n > $b + max(GROWTH_LINES, (int)ceil($b * GROWTH_PCT));
foreach (['oversized_files' => 'lines', 'long_functions' => 'lines'] as $set => $unit) {
    foreach ($now[$set] as $k => $n) {
        $b = $base[$set][$k] ?? null;
        if ($b === null) { $worse[] = "$set: $k is $n $unit (limit " . ($set === 'oversized_files' ? FILE_LINES : FUNC_LINES) . ')'; }
        elseif ($grew($n, (int)$b)) { $worse[] = "$set: $k grew to $n $unit (baseline $b)"; }
    }
}
foreach ($now['complex_functions'] as $k => $n) {
    $b = $base['complex_functions'][$k] ?? null;
    if ($b === null) { $worse[] = "complex_functions: $k has complexity $n (limit " . FUNC_COMPLEXITY . ')'; }
    elseif ($n > $b) { $worse[] = "complex_functions: $k rose to $n (baseline $b)"; }
}
foreach (['oversized_files', 'long_functions', 'complex_functions'] as $set) {
    foreach ($base[$set] as $k => $b) {
        if (!isset($now[$set][$k]) || $now[$set][$k] < $b) { $better[] = "$set: $k " . ($now[$set][$k] ?? 'under the limit') . " (baseline $b)"; }
    }
}
if ($dupPct > $base['duplicate_percent'] + DUP_SLACK) { $worse[] = sprintf('duplicate_percent: %.2f%% (baseline %.2f%%)', $dupPct, $base['duplicate_percent']); }
elseif ($dupPct < $base['duplicate_percent']) { $better[] = sprintf('duplicate_percent: %.2f%% (baseline %.2f%%)', $dupPct, $base['duplicate_percent']); }
if ($bundle > $base['bundle_bytes'] * (1 + BUNDLE_SLACK)) { $worse[] = sprintf('bundle_bytes: %d (baseline %d, +%d%% allowed)', $bundle, $base['bundle_bytes'], BUNDLE_SLACK * 100); }

$report = sprintf("Code quality: %d PHP and %d JavaScript files, %d lines; %d oversized files (baseline %d), %d long functions (%d), "
    . "%d complex functions (%d), %.2f%% duplicated (%.2f%%), browser bundle %d bytes (%d)\n",
    $phpCount, $jsCount, $totalLines, count($oversized), count($base['oversized_files']), count($long), count($base['long_functions']),
    count($complex), count($base['complex_functions']), $dupPct, $base['duplicate_percent'], $bundle, $base['bundle_bytes']);
echo $report;
foreach ($worse as $w) { echo "NEW $w\n"; }
foreach ($better as $b) { echo "improved $b - lower the baseline (--update)\n"; }
if (isset($opts['summary'])) {
    $md = "### Code quality metrics: " . ($worse ? 'FAIL' : 'PASS') . "\n\n| Metric | Now | Baseline | Limit |\n|---|---|---|---|\n"
        . sprintf("| Oversized files | %d | %d | %d lines |\n", count($oversized), count($base['oversized_files']), FILE_LINES)
        . sprintf("| Long functions | %d | %d | %d lines |\n", count($long), count($base['long_functions']), FUNC_LINES)
        . sprintf("| Complex functions | %d | %d | complexity %d |\n", count($complex), count($base['complex_functions']), FUNC_COMPLEXITY)
        . sprintf("| Duplicated code | %.2f%% | %.2f%% | +%.2f points |\n", $dupPct, $base['duplicate_percent'], DUP_SLACK)
        . sprintf("| Browser bundle | %d bytes | %d bytes | +%d%% |\n", $bundle, $base['bundle_bytes'], BUNDLE_SLACK * 100);
    if ($worse) { $md .= "\n" . implode("\n", array_map(fn($w) => "- $w", $worse)) . "\n"; }
    file_put_contents($opts['summary'], $md . "\n", FILE_APPEND);
}
exit($worse ? 1 : 0);
