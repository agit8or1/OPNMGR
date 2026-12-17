<?php
/**
 * Dependency change review (3.129.0). Compares composer.lock and package-lock.json with a base revision and lists every
 * package added, removed or changed (direct and transitive, runtime and development). It fails when a package that is
 * new or changed carries a licence outside the project's allowlist, or no licence at all, so a licence that would not
 * fit an MIT project is reviewed before it lands. Known vulnerabilities in the resulting lockfiles are OSV-Scanner's job
 * in the same CI job; Composer audit and npm ci cover integrity.
 *
 * Since 3.129.2 GitHub's dependency-review action also runs on pull requests (the ci.yml dependency-review job), for
 * vulnerabilities; its licence check is off because this script is the licence review.
 *
 *   php scripts/ci/dependency_diff.php --base=<git revision> [--summary=<file>] [--root=<dir>]
 *
 * Exit 0: no change, or every change is acceptable. Exit 1: a licence needs review. Exit 2: a lockfile could not be read.
 */
if (PHP_SAPI !== 'cli') {
    exit(1);
}
const ALLOWED_LICENCES = ['MIT', 'MIT-0', 'ISC', 'BSD-2-Clause', 'BSD-3-Clause', 'Apache-2.0', '0BSD', 'BlueOak-1.0.0',
    'MPL-2.0', 'Unlicense', 'CC0-1.0', 'Python-2.0', 'Zlib'];

$opts = getopt('', ['base:', 'summary:', 'root:']);
$root = rtrim($opts['root'] ?? dirname(__DIR__, 2), '/');
$base = $opts['base'] ?? '';
if ($base === '' || !preg_match('/^[A-Za-z0-9._\/~^-]+$/', $base)) {
    fwrite(STDERR, "dependency_diff: --base must name a git revision\n");
    exit(2);
}
chdir($root);

/** package => [version, licence] from a lockfile's JSON text; null when the text is not a lockfile. */
function dd_parse(string $file, ?string $json): ?array
{
    if ($json === null) { return []; } // the file did not exist at this revision
    $d = json_decode($json, true);
    if (!is_array($d)) { return null; }
    $out = [];
    if ($file === 'composer.lock') {
        if (!isset($d['packages'])) { return null; }
        foreach (array_merge($d['packages'], $d['packages-dev'] ?? []) as $p) {
            $out['composer:' . $p['name']] = [(string)$p['version'], implode(' OR ', (array)($p['license'] ?? []))];
        }
    } else {
        if (!isset($d['packages'])) { return null; }
        foreach ($d['packages'] as $path => $p) {
            if ($path === '' || !is_array($p)) { continue; }
            $name = preg_replace('#(^|/)node_modules/#', '$1', $path); // nested copies stay separate
            $lic = $p['license'] ?? '';
            $out['npm:' . $name] = [(string)($p['version'] ?? ''), is_array($lic) ? implode(' OR ', $lic) : (string)$lic];
        }
    }
    return $out;
}

/** True when an SPDX expression is acceptable: every OR branch is enough, every AND part must be allowed. */
function dd_licence_ok(string $expr): bool
{
    $expr = trim(str_replace(['(', ')'], '', $expr));
    if ($expr === '') { return false; }
    foreach (preg_split('/\s+OR\s+/i', $expr) as $alt) {
        $parts = preg_split('/\s+AND\s+/i', trim($alt));
        if (array_filter($parts, fn($l) => in_array(trim($l), ALLOWED_LICENCES, true)) === $parts) { return true; }
    }
    return false;
}

$rows = $review = [];
foreach (['composer.lock', 'package-lock.json'] as $file) {
    $old = shell_exec('git show ' . escapeshellarg($base . ':' . $file) . ' 2>/dev/null');
    $new = is_file($file) ? (string)file_get_contents($file) : null;
    $a = dd_parse($file, is_string($old) && $old !== '' ? $old : null);
    $b = dd_parse($file, $new);
    if ($a === null || $b === null) {
        fwrite(STDERR, "dependency_diff: {$file} is not a readable lockfile\n");
        exit(2);
    }
    foreach ($b as $k => [$v, $lic]) {
        if (!isset($a[$k])) { $rows[] = ['added', $k, '', $v, $lic]; }
        elseif ($a[$k][0] !== $v || $a[$k][1] !== $lic) { $rows[] = ['changed', $k, $a[$k][0], $v, $lic]; }
        else { continue; }
        if (!dd_licence_ok($lic)) { $review[] = "$k $v: licence '" . ($lic === '' ? 'none' : $lic) . "' is not on the allowlist"; }
    }
    foreach ($a as $k => [$v, $lic]) {
        if (!isset($b[$k])) { $rows[] = ['removed', $k, $v, '', $lic]; }
    }
}

printf("Dependency changes against %s: %d (%d added, %d changed, %d removed)\n", $base, count($rows),
    count(array_filter($rows, fn($r) => $r[0] === 'added')), count(array_filter($rows, fn($r) => $r[0] === 'changed')),
    count(array_filter($rows, fn($r) => $r[0] === 'removed')));
foreach ($rows as [$what, $k, $from, $to, $lic]) { echo "  $what $k " . trim("$from -> $to", ' ->') . " ($lic)\n"; }
foreach ($review as $r) { echo "REVIEW $r\n"; }
if (isset($opts['summary'])) {
    $md = '### Dependency changes: ' . ($review ? 'FAIL' : ($rows ? 'PASS' : 'PASS (no change)')) . "\n\n";
    if ($rows) {
        $md .= "| Change | Package | From | To | Licence |\n|---|---|---|---|---|\n";
        foreach ($rows as [$what, $k, $from, $to, $lic]) { $md .= "| $what | `$k` | $from | $to | $lic |\n"; }
    }
    foreach ($review as $r) { $md .= "\n- $r"; }
    file_put_contents($opts['summary'], $md . "\n\n", FILE_APPEND);
}
exit($review ? 1 : 0);
