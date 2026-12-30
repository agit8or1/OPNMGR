<?php
/**
 * Builds the public security evidence contract and its two documents from the reviewed inputs.
 *
 *   php scripts/security/trust_build.php                  write security/trust-v1.json, docs/OUTBOUND_CONNECTIONS.md,
 *                                                         docs/SECURITY_EVIDENCE.md
 *   php scripts/security/trust_build.php --check          exit 1 when the inputs or the contract break a rule (types,
 *                                                         enums, dates, repo, evidence hosts, unique ids, verified
 *                                                         items without evidence/commit/reviewedAt, source links that
 *                                                         name no file at their commit), when a generated file differs
 *                                                         from what the inputs produce, or when a generated document
 *                                                         has a broken relative link
 *   php scripts/security/trust_build.php --reconcile BASE HEAD
 *                                                         exit 1 when a security-relevant file changed in BASE..HEAD
 *                                                         without a change to security/inputs or a Trust-review trailer
 *   php scripts/security/trust_build.php --overlay RUNS.json --out NEW_FILE
 *                                                         build-time live overlay: apply workflow run results to the
 *                                                         contract and write it to FILE (outside the repository's
 *                                                         security/ and docs/). Refused for pull_request events and on
 *                                                         any repo/workflow/event/scope/SHA mismatch. Never writes back.
 *   --root DIR                                            operate on another tree (tests)
 *
 * No database, no network.
 */

declare(strict_types=1);

require_once __DIR__ . '/trust_render.php';

/**
 * Everything the inputs produce, keyed by repository path.
 * @param array<string, array<string,mixed>> $in
 * @return array<string,string>
 */
function trust_outputs(array $in): array
{
    $doc = trust_build($in);
    return [
        TRUST_OUT_JSON => trust_encode($doc),
        TRUST_OUT_CONNECTIONS => trust_render_connections($in),
        TRUST_OUT_EVIDENCE => trust_render_evidence($in, $doc),
    ];
}

/**
 * All problems with a tree's inputs and generated files; empty when --check passes.
 * @return list<string>
 */
function trust_check_tree(string $root, bool $gitLinks = true): array
{
    try {
        $in = trust_load_inputs($root);
    } catch (Throwable $e) {
        return [$e->getMessage()];
    }
    $p = trust_validate_inputs($in, $gitLinks ? $root : null);
    $doc = trust_build($in);
    array_push($p, ...trust_validate($doc));
    if ($p) { return $p; }   // rendering assumes valid inputs
    foreach (trust_outputs($in) as $path => $want) {
        $have = @file_get_contents("{$root}/{$path}");
        if ($have !== $want) { $p[] = "{$path} is not current: run php scripts/security/trust_build.php"; }
        if (str_ends_with($path, '.md')) { array_push($p, ...trust_broken_relative_links($root, $path, $want)); }
    }
    return $p;
}

/** @param list<string> $args */
function trust_arg(array $args, string $name): ?string
{
    $i = array_search($name, $args, true);
    return ($i !== false && isset($args[$i + 1])) ? $args[$i + 1] : null;
}

/** Overlays are new files only. Never follow an existing destination or
 * allow an alias of the evidence, documentation or Git directories. */
function trust_overlay_destination(string $root, string $out): ?string
{
    if ($out === '' || str_contains($out, "\0") || str_contains($out, '://') || str_ends_with($out, '/')) {
        return null;
    }
    $dir = realpath(dirname($out));
    $name = basename($out);
    if ($dir === false || !is_dir($dir) || $name === '.' || $name === '..') { return null; }
    foreach (['security', 'docs', '.git'] as $protected) {
        $pd = realpath($root . '/' . $protected);
        if ($pd !== false && str_starts_with($dir . '/', $pd . '/')) { return null; }
    }
    $path = $dir . '/' . $name;
    return is_link($path) || file_exists($path) ? null : $path;
}

/** Replace only the three reviewed generated files. Check the open file before
 * truncating it. Never replace linked or non-regular files. */
function trust_write_generated(string $root, string $path, string $content): bool
{
    if (!in_array($path, [TRUST_OUT_JSON, TRUST_OUT_CONNECTIONS, TRUST_OUT_EVIDENCE], true)) { return false; }
    $base = realpath($root);
    if ($base === false) { return false; }
    $dir = $base . '/' . dirname($path);
    if (!is_dir($dir) && !@mkdir($dir, 0755)) { return false; }
    if (realpath($dir) !== $dir) { return false; }
    $dest = $base . '/' . $path;
    clearstatcache(true, $dest);
    if (is_link($dest) || (file_exists($dest) && !is_file($dest))) { return false; }
    $fh = @fopen($dest, is_file($dest) ? 'r+b' : 'xb');
    if ($fh === false) { return false; }
    try {
        if (!flock($fh, LOCK_EX)) { return false; }
        $opened = fstat($fh);
        clearstatcache(true, $dest);
        $named = @lstat($dest);
        if (!$opened || !$named || $opened['nlink'] !== 1 || ($named['mode'] & 0170000) !== 0100000
            || $opened['dev'] !== $named['dev'] || $opened['ino'] !== $named['ino']) {
            return false;
        }
        return ftruncate($fh, 0) && fwrite($fh, $content) === strlen($content) && fflush($fh);
    } finally {
        fclose($fh);
    }
}

// Included by tests for its functions; run only as a script.
if (PHP_SAPI !== 'cli' || realpath($_SERVER['argv'][0] ?? '') !== realpath(__FILE__)) {
    return;
}

$args = array_slice($_SERVER['argv'], 1);
$root = trust_arg($args, '--root') ?? dirname(__DIR__, 2);

if (in_array('--check', $args, true)) {
    $p = trust_check_tree($root);
    if ($p) {
        fwrite(STDERR, "security evidence check failed:\n  - " . implode("\n  - ", $p) . "\n");
        exit(1);
    }
    $in = trust_load_inputs($root);
    $staleAt = trust_add_hours((string)$in['checks']['asOf'], TRUST_FEED_STALE_HOURS);
    if (gmdate('Y-m-d\TH:i:s\Z') > $staleAt) {
        echo "notice: feed indicators in docs/SECURITY_EVIDENCE.md are stale since {$staleAt}; refresh security/inputs/checks.json\n";
    }
    $doc = trust_build($in);
    $n = array_map(fn($a) => count($doc[$a]), TRUST_ARRAYS);
    printf("security evidence current: %d claims, %d checks, %d connections, %d artifacts\n", ...$n);
    exit(0);
}

if (in_array('--reconcile', $args, true)) {
    $base = trust_arg($args, '--reconcile');
    $i = array_search('--reconcile', $args, true);
    $head = $args[(int)$i + 2] ?? 'HEAD';
    if ($base === null) { fwrite(STDERR, "usage: --reconcile BASE HEAD\n"); exit(2); }
    $p = trust_reconcile($root, $base, $head, trust_all_ids(trust_build(trust_load_inputs($root))));
    if ($p) { fwrite(STDERR, "trust review reconciliation failed:\n  - " . implode("\n  - ", $p) . "\n"); exit(1); }
    exit(0);
}

if (($overlayFile = trust_arg($args, '--overlay')) !== null) {
    $out = trust_arg($args, '--out');
    $event = (string)getenv('GITHUB_EVENT_NAME');
    if (str_starts_with($event, 'pull_request')) { fwrite(STDERR, "overlay refused: pull_request events never update the evidence\n"); exit(1); }
    if ($out === null) { fwrite(STDERR, "overlay needs --out FILE\n"); exit(2); }
    $dest = trust_overlay_destination($root, $out);
    if ($dest === null) { fwrite(STDERR, "overlay refused: choose a new file outside protected directories\n"); exit(1); }
    $in = trust_load_inputs($root);
    [$doc, $p] = trust_apply_overlay(trust_build($in), $in, trust_read_json($overlayFile));
    if ($p) { fwrite(STDERR, "overlay rejected:\n  - " . implode("\n  - ", $p) . "\n"); exit(1); }
    $content = trust_encode($doc);
    $fh = @fopen($dest, 'xb');
    if ($fh === false) { fwrite(STDERR, "overlay refused: cannot create output\n"); exit(1); }
    $ok = fwrite($fh, $content) === strlen($content) && fflush($fh);
    fclose($fh);
    if (!$ok) { fwrite(STDERR, "overlay write failed\n"); exit(1); }
    echo "overlay applied: {$out}\n";
    exit(0);
}

$in = trust_load_inputs($root);
$p = array_merge(trust_validate_inputs($in), trust_validate(trust_build($in)));
if ($p) { fwrite(STDERR, "security/inputs break the evidence rules:\n  - " . implode("\n  - ", $p) . "\n"); exit(1); }
foreach (trust_outputs($in) as $path => $content) {
    if (!trust_write_generated($root, $path, $content)) {
        fwrite(STDERR, "cannot safely write generated evidence\n");
        exit(1);
    }
    echo "wrote {$path}\n";
}
