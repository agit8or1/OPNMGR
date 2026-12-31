<?php
/**
 * The public security evidence contract (security/trust-v1.json) must follow its schema and match its reviewed inputs.
 *
 * Run with: php tests/trust_contract_test.php      (no database, no network)
 *
 * Covers scripts/security/trust_build.php (validation, deterministic build, --check, live overlay, trust review
 * reconciliation) and scripts/security/check_destinations.php (external destination drift) with synthetic fixtures
 * (tests/fixtures/trust-v1/) and synthetic trees in a temporary directory, then checks that the committed contract
 * and documents are current.
 */

declare(strict_types=1);

define('TRUST_TEST_ROOT', dirname(__DIR__));
require_once TRUST_TEST_ROOT . '/scripts/security/trust_build.php';
require_once TRUST_TEST_ROOT . '/scripts/security/check_destinations.php';

$passed = 0;
$failed = 0;
function check(string $what, bool $ok, string $detail = ''): void
{
    global $passed, $failed;
    if ($ok) { $passed++; return; }
    $failed++;
    echo "FAIL: {$what}\n" . ($detail !== '' ? "      {$detail}\n" : '');
}
/** @param list<string> $problems */
function has(array $problems, string $needle): bool
{
    foreach ($problems as $p) { if (str_contains($p, $needle)) { return true; } }
    return false;
}
/** @return array<string,mixed> */
function fixture(string $name): array
{
    return trust_read_json(TRUST_TEST_ROOT . "/tests/fixtures/trust-v1/{$name}.json");
}
function tmpdir(): string
{
    $d = sys_get_temp_dir() . '/opnmgr-trust-' . bin2hex(random_bytes(4));
    mkdir($d, 0700, true);
    register_shutdown_function(fn() => exec('rm -rf ' . escapeshellarg($d)));
    return $d;
}
function put(string $root, string $path, string $content): void
{
    if (!is_dir(dirname("{$root}/{$path}"))) { mkdir(dirname("{$root}/{$path}"), 0700, true); }
    file_put_contents("{$root}/{$path}", $content);
}
/** @param list<string> $args */
function tc_sh(string $dir, array $args): int
{
    $cmd = 'git -C ' . escapeshellarg($dir) . ' -c user.name=t -c user.email=t@t.invalid -c commit.gpgsign=false';
    foreach ($args as $a) { $cmd .= ' ' . escapeshellarg($a); }
    exec($cmd . ' >/dev/null 2>&1', $o, $rc);
    return $rc;
}

// --- Schema -------------------------------------------------------------------
echo "Schema\n";
$valid = fixture('valid');
check('the valid synthetic fixture passes', trust_validate($valid) === [], implode('; ', trust_validate($valid)));
check('empty inventories are valid (never inferred as zero risk, just absent)', trust_validate(['claims' => [], 'checks' => [], 'connections' => [], 'artifacts' => []] + $valid) === []);

$expect = [
    'missing-key' => 'missing key(s) runUrl', 'bad-status' => 'status must be one of', 'bad-date' => 'reviewedAt must be a UTC',
    'non-utc-date' => 'reviewedAt must be a UTC', 'wrong-repo' => 'repo must be', 'evidence-host' => 'not an allowed evidence host',
    'evidence-http' => 'is not an https URL', 'duplicate-id' => 'duplicate id', 'verified-no-evidence' => 'verified without evidence',
    'verified-no-commit' => 'verified without an exact commit', 'verified-no-reviewed-at' => 'verified without reviewedAt',
    'moving-ref' => 'moving ref',
];
foreach ($expect as $name => $needle) {
    $p = trust_validate(fixture("invalid-{$name}"));
    check("invalid fixture {$name} is rejected ({$needle})", has($p, $needle), implode('; ', $p));
}
foreach (TRUST_ROOT_KEYS as $k) {
    $d = $valid;
    unset($d[$k]);
    check("root without {$k} is rejected", has(trust_validate($d), "missing key(s) {$k}"));
}
$samples = ['claims' => $valid['claims'][0], 'checks' => $valid['checks'][0], 'connections' => $valid['connections'][0],
    'artifacts' => ['id' => 'synthetic-artifact', 'version' => null, 'commit' => null, 'reviewedAt' => null, 'evidence' => [], 'status' => 'unknown',
        'limitations' => 'x', 'kind' => 'k', 'url' => 'https://github.com/agit8or1/OPNMGR/releases', 'sha256' => null, 'verification' => null]];
foreach ($samples as $arr => $item) {
    $d = $valid;
    $d[$arr] = [$item];
    check("a minimal {$arr} item is valid", trust_validate($d) === [], implode('; ', trust_validate($d)));
    foreach (array_merge(TRUST_COMMON_KEYS, TRUST_EXTRA_KEYS[$arr]) as $k) {
        $m = $item;
        unset($m[$k]);
        $d[$arr] = [$m];
        check("{$arr} item without {$k} is rejected", has(trust_validate($d), "missing key(s) {$k}"));
    }
    $d[$arr] = [$item + ['extra' => 1]];
    check("{$arr} item with an unknown key is rejected", has(trust_validate($d), 'unknown key(s) extra'));
}
$mut = function (string $arr, string $key, mixed $value) use ($valid): array {
    $d = $valid;
    $d[$arr][0][$key] = $value;
    return trust_validate($d);
};
check('claims: wrong defaultState enum', has($mut('claims', 'defaultState', 'enabled'), 'defaultState must be one of'));
check('checks: wrong result enum', has($mut('checks', 'result', 'success'), 'result must be one of'));
check('connections: enabledByDefault must be boolean or null', has($mut('connections', 'enabledByDefault', 'yes'), 'enabledByDefault'));
check('commit must be a full SHA', has($mut('claims', 'commit', 'abdaa08'), 'full 40-character'));
check('reviewedAt with fractional seconds is not the contract form', has($mut('claims', 'reviewedAt', '2026-01-02T03:04:05.000Z'), 'UTC'));
check('reviewedAt 24:00 is rejected', has($mut('claims', 'reviewedAt', '2026-01-02T24:00:00Z'), 'UTC'));
check('a pass without its run is rejected', has($mut('checks', 'runUrl', null), "without the runUrl"));
check('a verified check needs a pass', has($mut('checks', 'result', 'fail'), 'verified only when its result is pass'));
check('runUrl must be a run of this repository', has($mut('checks', 'runUrl', 'https://github.com/agit8or1/OPNMGR/pulls'), 'workflow run'));
check('evidence from another repository is rejected',
    has($mut('claims', 'evidence', ['https://github.com/someone/OPNMGR/actions/runs/1']), 'does not belong'));
check('evidence with credentials is rejected',
    has($mut('claims', 'evidence', ['https://user@github.com/agit8or1/OPNMGR/actions/runs/1']), 'credentials'));
check('a source link bound to another commit is rejected', has($mut('claims', 'evidence',
    ['https://github.com/agit8or1/OPNMGR/blob/2222222222222222222222222222222222222222/README.md']), "not the item's commit"));
check('policyUrl may be on mspzero.com', trust_validate($valid) === [] && $valid['policyUrl'] === 'https://mspzero.com/security');
$d = $valid; $d['reportUrl'] = 'https://mspzero.com/report';
check('reportUrl may not be on mspzero.com (evidence hosts only)', has(trust_validate($d), 'reportUrl'));
$d = $valid; $d['policyUrl'] = 'http://mspzero.com/security';
check('policyUrl must be HTTPS', has(trust_validate($d), 'policyUrl'));
$d = $valid; $d['schemaVersion'] = '1';
check('schemaVersion must be the integer 1', has(trust_validate($d), 'schemaVersion'));
$d = $valid; $d['artifacts'] = [array_merge($samples['artifacts'], ['status' => 'verified', 'commit' => str_repeat('1', 40),
    'reviewedAt' => '2026-01-02T03:04:05Z', 'evidence' => ['https://github.com/agit8or1/OPNMGR/releases']])];
check('a verified artifact needs its sha256 and verification', has(trust_validate($d), 'needs its sha256'));

// --- Build --------------------------------------------------------------------
echo "Build\n";
$in = trust_load_inputs(TRUST_TEST_ROOT);
$shuffled = $in;
foreach (TRUST_ARRAYS as $arr) { $shuffled[$arr]['items'] = array_reverse($shuffled[$arr]['items']); }
check('the build is deterministic and independent of input order', trust_encode(trust_build($in)) === trust_encode(trust_build($shuffled)));
check('input-only "_" keys never reach the contract', !str_contains(trust_encode(trust_build($in)), '"_'));
check('the committed inputs pass every rule', trust_validate_inputs($in) === [] && trust_validate(trust_build($in)) === [],
    implode('; ', array_merge(trust_validate_inputs($in), trust_validate(trust_build($in)))));
$p = trust_check_tree(TRUST_TEST_ROOT);
check('generated files are current (security/trust-v1.json, docs/OUTBOUND_CONNECTIONS.md, docs/SECURITY_EVIDENCE.md)', $p === [], implode('; ', $p));
$doc = trust_build($in);
$release = $in['checks']['dashboard']['release']['commit'];
check('verified items are bound to the released commit, not the commit holding the inputs',
    array_filter(array_merge($doc['claims'], $doc['checks'], $doc['artifacts']), fn($i) => $i['status'] === 'verified' && $i['commit'] !== $release) === []);
check('no connection is claimed verified without an observation', array_filter($doc['connections'], fn($c) => $c['status'] === 'verified') === []);

// A tree whose generated files drifted, or whose inputs break a rule, fails --check.
$t = tmpdir();
foreach (array_merge(array_map(fn($f) => "security/inputs/{$f}.json", TRUST_INPUT_FILES), [TRUST_OUT_JSON, TRUST_OUT_CONNECTIONS, TRUST_OUT_EVIDENCE]) as $f) {
    put($t, $f, (string)file_get_contents(TRUST_TEST_ROOT . "/{$f}"));
}
check('a faithful copy of the tree passes --check (no git: source links not resolved)', trust_check_tree($t, false) === [], implode('; ', trust_check_tree($t, false)));
put($t, TRUST_OUT_EVIDENCE, "edited by hand\n");
check('--check fails when a generated document was edited', has(trust_check_tree($t, false), 'docs/SECURITY_EVIDENCE.md is not current'));
put($t, TRUST_OUT_EVIDENCE, (string)file_get_contents(TRUST_TEST_ROOT . '/' . TRUST_OUT_EVIDENCE));
$claims = trust_read_json("{$t}/security/inputs/claims.json");
$claims['items'][0]['reviewedAt'] = null;
put($t, 'security/inputs/claims.json', json_encode($claims));
check('--check fails on a verified input without reviewedAt', has(trust_check_tree($t, false), 'verified without reviewedAt'));
put($t, 'security/inputs/claims.json', '{not json');
check('--check fails on malformed input', has(trust_check_tree($t, false), 'is not a JSON object'));
check('a broken relative link is reported', has(trust_broken_relative_links($t, 'docs/x.md', '[a](missing.md) [b](https://github.com/x) [c](#anchor)'), "broken relative link 'missing.md'"));
check('the committed documents have no broken relative links',
    trust_broken_relative_links(TRUST_TEST_ROOT, TRUST_OUT_CONNECTIONS, (string)file_get_contents(TRUST_TEST_ROOT . '/' . TRUST_OUT_CONNECTIONS)) === []
    && trust_broken_relative_links(TRUST_TEST_ROOT, TRUST_OUT_EVIDENCE, (string)file_get_contents(TRUST_TEST_ROOT . '/' . TRUST_OUT_EVIDENCE)) === []);
$bad = $in;
$bad['connections']['items'][0]['evidence'][] = 'https://github.com/agit8or1/OPNMGR/blob/' . $release . '/no/such/file.php';
check('a source link naming no file at its commit is reported (when the commit is available)',
    trust_git(TRUST_TEST_ROOT, ['cat-file', '-e', $release . '^{commit}']) === null || has(trust_check_source_links($bad, TRUST_TEST_ROOT), 'does not exist at'));

// --- Overlay ------------------------------------------------------------------
echo "Overlay\n";
$sha = $release;   // the commit the evidence is bound to
$ov = ['repo' => 'agit8or1/OPNMGR', 'workflow' => '.github/workflows/ci.yml', 'event' => 'push', 'ref' => 'refs/heads/main', 'sha' => $sha,
    'runUrl' => 'https://github.com/agit8or1/OPNMGR/actions/runs/9', 'jobs' => [['name' => 'PHP syntax', 'conclusion' => 'failure',
        'url' => 'https://github.com/agit8or1/OPNMGR/actions/runs/9/job/10']]];
[$o, $p] = trust_apply_overlay($doc, $in, $ov);
$row = array_values(array_filter($o['checks'], fn($c) => $c['id'] === 'ci-php-syntax'))[0];
check('a matching overlay is applied', $p === [] && $row['result'] === 'fail' && $row['status'] === 'failed'
    && $row['runUrl'] === 'https://github.com/agit8or1/OPNMGR/actions/runs/9/job/10', implode('; ', $p));
$rejects = [
    'another repository' => ['repo' => 'someone/else'], 'a pull_request event' => ['event' => 'pull_request'],
    'pull_request_target' => ['event' => 'pull_request_target'], 'an unknown event' => ['event' => 'issue_comment'],
    'another SHA' => ['sha' => str_repeat('2', 40)], 'a short SHA' => ['sha' => substr($sha, 0, 7)], 'another scope' => ['ref' => 'refs/heads/feature/x'],
    'another workflow' => ['workflow' => '.github/workflows/codeql.yml'], 'a job matching no check' => ['jobs' => [['name' => 'Nope', 'conclusion' => 'success']]],
    'no jobs' => ['jobs' => []],
];
foreach ($rejects as $what => $change) {
    [$o, $p] = trust_apply_overlay($doc, $in, array_merge($ov, $change));
    check("an overlay from {$what} is rejected and changes nothing", $p !== [] && $o === $doc);
}
$out = tmpdir() . '/overlay.json';
put(dirname($out), 'runs.json', json_encode(array_merge($ov, ['event' => 'pull_request'])));
exec('GITHUB_EVENT_NAME=pull_request php ' . escapeshellarg(TRUST_TEST_ROOT . '/scripts/security/trust_build.php') . ' --overlay '
    . escapeshellarg(dirname($out) . '/runs.json') . ' --out ' . escapeshellarg($out) . ' 2>&1', $o2, $rc);
check('the CLI refuses an overlay on a pull_request event and writes nothing', $rc === 1 && !file_exists($out));
exec('php ' . escapeshellarg(TRUST_TEST_ROOT . '/scripts/security/trust_build.php') . ' --overlay '
    . escapeshellarg(dirname($out) . '/runs.json') . ' --out ' . escapeshellarg(TRUST_TEST_ROOT . '/security/overlay.json') . ' 2>&1', $o3, $rc3);
check('the CLI never writes an overlay back into security/', $rc3 === 1 && !file_exists(TRUST_TEST_ROOT . '/security/overlay.json'));

$sandbox = tmpdir();
put($sandbox, 'docs/keep.md', 'unchanged');
put($sandbox, 'security/keep.json', 'original');
symlink($sandbox . '/security', $sandbox . '/alias');
symlink($sandbox . '/docs/keep.md', $sandbox . '/link.json');
check('overlay accepts a new file', trust_overlay_destination($sandbox, $sandbox . '/new.json') === realpath($sandbox) . '/new.json');
foreach (['alias/new.json', 'docs/new.json', 'link.json', 'missing/out.json', 'security/../docs/new.json'] as $unsafe) {
    check("overlay refuses {$unsafe}", trust_overlay_destination($sandbox, $sandbox . '/' . $unsafe) === null);
}
check('generated output refuses unexpected paths', !trust_write_generated($sandbox, 'docs/keep.md', 'changed'));
symlink($sandbox . '/docs/keep.md', $sandbox . '/' . TRUST_OUT_JSON);
check('a symlink cannot redirect a generated file', !trust_write_generated($sandbox, TRUST_OUT_JSON, 'changed'));
link($sandbox . '/docs/keep.md', $sandbox . '/' . TRUST_OUT_CONNECTIONS);
check('a hard link cannot redirect a generated file', !trust_write_generated($sandbox, TRUST_OUT_CONNECTIONS, 'changed'));
check('the original file remains unchanged', file_get_contents($sandbox . '/docs/keep.md') === 'unchanged');
check('a regular output can be created and shortened', trust_write_generated($sandbox, TRUST_OUT_EVIDENCE, 'long text')
    && trust_write_generated($sandbox, TRUST_OUT_EVIDENCE, 'ok') && file_get_contents($sandbox . '/' . TRUST_OUT_EVIDENCE) === 'ok');

// --- Destination drift ----------------------------------------------------------
echo "Destination drift\n";
$t = tmpdir();
put($t, 'security/inputs/connections.json', json_encode(['items' => [['id' => 'x', '_hosts' => ['api.known.net', 'gone.known.net']]],
    'nonOutboundMentions' => [['host' => 'docs.known.net', 'reason' => 'link'], ['host' => 'stale.known.net', 'reason' => 'link']]]));
put($t, 'inc/a.php', "<?php \$u = 'https://api.known.net/v1'; \$d = 'https://docs.known.net/x'; curl_init('https://new.unreviewed.net/x');\n");
put($t, 'agent/x.sh', "fetch -o - wss://other.unreviewed.org/socket\n");
put($t, 'vendor/lib.php', "<?php 'https://vendor.unreviewed.net';\n");
put($t, 'tests/t.php', "<?php 'https://test.unreviewed.net';\n");
put($t, 'docs/x.md', "https://doc.unreviewed.net\n");
put($t, 'inc/b.php', "<?php 'https://manager.example.com'; 'https://fw.lan'; 'http://192.0.2.1/'; 'https://x.test';\n");
$found = dest_scan($t);
$r = dest_compare(trust_read_json("{$t}/security/inputs/connections.json"), $found);
check('an unreviewed host in product code is reported with its location',
    isset($r['unreviewed']['new.unreviewed.net']) && $r['unreviewed']['new.unreviewed.net'] === ['inc/a.php:1']);
check('agent shell scripts and non-http schemes are scanned', isset($r['unreviewed']['other.unreviewed.org']));
check('vendor, tests and docs are not product code', !isset($found['vendor.unreviewed.net']) && !isset($found['test.unreviewed.net']) && !isset($found['doc.unreviewed.net']));
check('reserved example names and IP literals are ignored', !isset($found['manager.example.com']) && !isset($found['fw.lan']) && !isset($found['x.test']) && !isset($found['192.0.2.1']));
check('reviewed connection hosts and mentions pass', !isset($r['unreviewed']['api.known.net']) && !isset($r['unreviewed']['docs.known.net']));
check('a connection host no longer named is reported as unused', $r['unused'] === ['gone.known.net']);
check('a reviewed mention that no longer occurs is reported', $r['staleMentions'] === ['stale.known.net']);
exec('php ' . escapeshellarg(TRUST_TEST_ROOT . '/scripts/security/check_destinations.php') . ' --root ' . escapeshellarg($t) . ' 2>&1', $o4, $rc4);
check('the CLI fails on the synthetic tree', $rc4 === 1 && str_contains(implode("\n", $o4), 'new.unreviewed.net'));
exec('php ' . escapeshellarg(TRUST_TEST_ROOT . '/scripts/security/check_destinations.php') . ' 2>&1', $o5, $rc5);
check('the repository has no unreviewed external destination', $rc5 === 0, implode("\n", $o5));

// --- Trust review reconciliation --------------------------------------------------
echo "Trust review reconciliation\n";
$g = tmpdir();
tc_sh($g, ['init', '-q']);
put($g, 'inc/permissions.php', "<?php // v1\n");
put($g, 'security/inputs/claims.json', "{}\n");
put($g, 'README.md', "x\n");
tc_sh($g, ['add', '-A']);
tc_sh($g, ['commit', '-q', '-m', 'base']);
$base = trim((string)trust_git($g, ['rev-parse', 'HEAD']));
check('unrelated git operations are not available to trust review', trust_git($g, ['status']) === null);
file_put_contents($g . '/untracked_scratch.php', "<?php // https://untracked-host.dev/x\n");
$tracked = trust_git($g, ['ls-files']);
check('the destination scan reads tracked files only in a git checkout',
    $tracked !== null && $tracked !== '' && !in_array('untracked_scratch.php', dest_files($g), true) && !isset(dest_scan($g)['untracked-host.dev']));
unlink($g . '/untracked_scratch.php');
check('an unavailable head cannot pass as an empty diff',
      has(trust_reconcile($g, $base, 'missing-revision', []), 'could not determine changed files'));
$commit = function (string $file, string $content, string $msg) use ($g): string {
    put($g, $file, $content);
    tc_sh($g, ['add', '-A']);
    tc_sh($g, ['commit', '-q', '-m', $msg]);
    return trim((string)trust_git($g, ['rev-parse', 'HEAD']));
};
ob_start();
$h1 = $commit('README.md', "y\n", 'docs only');
check('an unrelated change needs no trust review', trust_reconcile($g, $base, $h1, ['known-id']) === []);
$h2 = $commit('inc/permissions.php', "<?php // v2\n", 'change permissions');
check('a security-relevant change without review or trailer fails', has(trust_reconcile($g, $base, $h2, ['known-id']), 'inc/permissions.php'));
$h3 = $commit('README.md', "z\n", "follow-up\n\nTrust-review: none - only renamed a variable");
check('a Trust-review: none - <reason> trailer accepts it', trust_reconcile($g, $base, $h3, ['known-id']) === []);
$h4 = $commit('inc/scope.php', "<?php\n", "scope\n\nTrust-review: unknown-id");
check('a trailer naming an unknown item is rejected', has(trust_reconcile($g, $h3, $h4, ['known-id']), "names no known evidence item"));
$h5 = $commit('inc/scope.php', "<?php // 2\n", "scope\n\nTrust-review: known-id");
check('a trailer naming a known item accepts it', trust_reconcile($g, $h4, $h5, ['known-id']) === []);
$h6 = $commit('inc/scope.php', "<?php // 3\n", 'scope again');
$h7 = $commit('security/inputs/claims.json', "{\"x\":1}\n", 'inputs reviewed');
check('changing security/inputs in the same range accepts it', trust_reconcile($g, $h5, $h7, ['known-id']) === []);
$h8 = $commit('inc/scope.php', "<?php // 4\n", "scope\n\nTrust-review: none - short");
check('a none trailer with a reason under ten characters is rejected', trust_reconcile($g, $h7, $h8, ['known-id']) !== []);
check('a missing base commit is reported', has(trust_reconcile($g, str_repeat('0', 40), $h8, []), 'not available'));
ob_end_clean();
check('every path the reconciliation watches exists in the repository',
    array_filter(TRUST_RELEVANT_PATHS, fn($f) => !file_exists(TRUST_TEST_ROOT . "/{$f}")) === [],
    implode(', ', array_filter(TRUST_RELEVANT_PATHS, fn($f) => !file_exists(TRUST_TEST_ROOT . "/{$f}"))));
check('CI runs this suite, the --check, the destination check and the reconciliation',
    (bool)preg_match('#php tests/trust_contract_test\.php#', $ci = (string)file_get_contents(TRUST_TEST_ROOT . '/.github/workflows/ci.yml'))
    && str_contains($ci, 'php scripts/security/trust_build.php --check') && str_contains($ci, 'php scripts/security/check_destinations.php')
    && str_contains($ci, 'php scripts/security/trust_build.php --reconcile'));

echo "\n{$passed} passed, {$failed} failed\n";
exit($failed === 0 ? 0 : 1);
