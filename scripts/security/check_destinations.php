<?php
/**
 * External destination drift check. Scans tracked product code for literal external URLs (http, https, ws, wss,
 * ldap, ldaps) and fails when a host is neither a reviewed connection (security/inputs/connections.json, `_hosts`)
 * nor a reviewed non-outbound mention (`nonOutboundMentions`: documentation links, schema identifiers).
 *
 *   php scripts/security/check_destinations.php [--root DIR]
 *
 * Exit 0 clean, 1 unreviewed host(s) or a reviewed mention that no longer occurs, 2 the inventory could not be read.
 *
 * Scope: first-party code (vendor/, tests/, docs/, node_modules/, .claude/, .github/, assets/vendor/, backups/, the
 * vendored Connect SDK lib/agit8or-connect/, the CI-only tooling scripts/ci/, lock files and Markdown are excluded). It finds literal URLs only:
 * destinations built at runtime, written without a scheme (for example the seeded iperf3 server list) or typed in by
 * an administrator are reviewed by hand in the inventory. Reserved example names (RFC 2606/6761: example.*, *.test,
 * *.invalid, *.localhost, *.local, *.lan) and IP literals are ignored.
 */

declare(strict_types=1);

require_once __DIR__ . '/trust_lib.php';

const DEST_EXCLUDE = '#^(vendor|tests|docs|node_modules|\.claude|\.github|assets/vendor|backups|\.archive|lib/agit8or-connect|scripts/ci|security)/|\.md$|(^|/)(package-lock\.json|composer\.lock)$#';
const DEST_EXTENSIONS = '#\.(php|phtml|inc|sh|py|js|mjs|json|sql|xml|volt|conf|cron|rc|toml|ya?ml)$|(^|/)[^./]+$#';
const DEST_URL = '#\b(?:https?|wss?|ldaps?)://([A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?)+)#';

/** True for names that never denote a real outbound destination. */
function dest_ignored_host(string $h): bool
{
    $h = strtolower($h);
    if (filter_var($h, FILTER_VALIDATE_IP)) { return true; }
    return (bool)preg_match('/(^|\.)(example\.(com|net|org)|example|test|invalid|localhost|local|lan|internal)$/', $h);
}

/**
 * Files to scan, relative to $root: tracked files when $root is a git checkout, otherwise every file under it.
 * @return list<string>
 */
function dest_files(string $root): array
{
    $list = trust_git($root, ['ls-files']);
    if ($list === null || !is_dir("{$root}/.git") && !is_file("{$root}/.git")) {
        $list = [];
        $it = new RecursiveIteratorIterator(new RecursiveDirectoryIterator($root, FilesystemIterator::SKIP_DOTS));
        foreach ($it as $f) {
            $list[] = substr((string)$f, strlen($root) + 1);
        }
        sort($list);
    } else {
        $list = explode("\n", $list);
    }
    return array_values(array_filter($list, fn($f) => $f !== '' && !preg_match(DEST_EXCLUDE, $f) && preg_match(DEST_EXTENSIONS, $f)));
}

/**
 * Hosts named in the files, with up to three locations each.
 * @return array<string, list<string>>
 */
function dest_scan(string $root): array
{
    $found = [];
    foreach (dest_files($root) as $f) {
        $src = @file_get_contents("{$root}/{$f}");
        if ($src === false || str_contains(substr($src, 0, 8000), "\0")) { continue; }   // unreadable or binary
        foreach (explode("\n", $src) as $n => $line) {
            if (!preg_match_all(DEST_URL, $line, $m)) { continue; }
            foreach ($m[1] as $host) {
                $host = strtolower($host);
                if (dest_ignored_host($host)) { continue; }
                if (count($found[$host] ?? []) < 3) { $found[$host][] = "{$f}:" . ($n + 1); }
            }
        }
    }
    ksort($found);
    return $found;
}

/**
 * Compare the scan with the reviewed inventory.
 * @param array<string,mixed> $connections security/inputs/connections.json
 * @param array<string, list<string>> $found
 * @return array{unreviewed: array<string, list<string>>, unused: list<string>, staleMentions: list<string>}
 */
function dest_compare(array $connections, array $found): array
{
    $known = [];
    foreach ($connections['items'] ?? [] as $c) {
        foreach ((array)($c['_hosts'] ?? []) as $h) { $known[strtolower((string)$h)] = 'connection'; }
    }
    foreach ($connections['nonOutboundMentions'] ?? [] as $m) { $known[strtolower((string)$m['host'])] ??= 'mention'; }
    $unreviewed = array_diff_key($found, $known);
    $unused = array_keys(array_diff_key(array_filter($known, fn($k) => $k === 'connection'), $found));
    sort($unused);
    // A reviewed mention that matches nothing is removed, so the allowlist cannot grow stale and hide a future call.
    $stale = array_keys(array_diff_key(array_filter($known, fn($k) => $k === 'mention'), $found));
    sort($stale);
    return ['unreviewed' => $unreviewed, 'unused' => $unused, 'staleMentions' => $stale];
}

// Included by tests for its functions; run only as a script.
if (PHP_SAPI !== 'cli' || realpath($_SERVER['argv'][0] ?? '') !== realpath(__FILE__)) {
    return;
}

$args = array_slice($_SERVER['argv'], 1);
$i = array_search('--root', $args, true);
$root = ($i !== false && isset($args[$i + 1])) ? rtrim($args[$i + 1], '/') : dirname(__DIR__, 2);
try {
    $connections = trust_read_json("{$root}/security/inputs/connections.json");
} catch (Throwable $e) {
    fwrite(STDERR, $e->getMessage() . "\n");
    exit(2);
}
$found = dest_scan($root);
$r = dest_compare($connections, $found);
foreach ($r['unused'] as $h) {
    echo "notice: {$h} is listed as a connection host but no longer appears literally in product code\n";
}
if ($r['staleMentions']) {
    fwrite(STDERR, "nonOutboundMentions that no product code mentions any more (remove them): " . implode(', ', $r['staleMentions']) . "\n");
}
if ($r['unreviewed'] || $r['staleMentions']) {
    if ($r['unreviewed']) { fwrite(STDERR, "external hosts in product code that security/inputs/connections.json does not review:\n"); }
    foreach ($r['unreviewed'] as $h => $where) { fwrite(STDERR, "  - {$h} (" . implode(', ', $where) . ")\n"); }
    fwrite(STDERR, "Add the host to the connection it belongs to (_hosts), or to nonOutboundMentions with a reason, then run php scripts/security/trust_build.php.\n");
    exit(1);
}
printf("destinations reviewed: %d hosts in %d files\n", count($found), count(dest_files($root)));
