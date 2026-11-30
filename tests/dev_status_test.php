<?php
/**
 * The development status must be impossible to inflate and must match the tree.
 *
 * Run with: php tests/dev_status_test.php      (no database needed)
 *
 * scripts/dev_status.php grades docs/roadmap.json. These checks pin the rules
 * that keep the percentage honest: complete needs real-firewall evidence and a
 * test CI runs, simulated evidence stops at awaiting verification, blocked and
 * deferred need a reason, items cannot be deleted, and the committed indicators
 * are exactly what the roadmap produces.
 */

declare(strict_types=1);

require_once dirname(__DIR__) . '/scripts/dev_status.php';

$passed = 0;
$failed = 0;
function check(string $what, bool $ok, string $detail = ''): void
{
    global $passed, $failed;
    if ($ok) { $passed++; return; }
    $failed++;
    echo "FAIL: {$what}\n" . ($detail !== '' ? "      {$detail}\n" : '');
}
function has(array $problems, string $needle): bool
{
    foreach ($problems as $p) if (str_contains($p, $needle)) return true;
    return false;
}

$roadmap = load_roadmap(rd(ROADMAP_JSON), ROADMAP_JSON);

// --- The committed roadmap -------------------------------------------------
$problems = validate($roadmap);
check('docs/roadmap.json passes every grading rule', $problems === [], implode('; ', $problems));

$catIds = array_column($roadmap['categories'], 'id');
check('the twenty development categories are tracked', count($catIds) === 20);
check('every status class is a known one', array_keys(STATUSES) === ['complete', 'awaiting_verification', 'partial', 'in_progress', 'planned', 'blocked', 'deferred']);

foreach ($roadmap['items'] as $it) {
    if ($it['status'] === 'complete') {
        check("{$it['id']}: complete rests on real-device evidence", in_array($it['evidence'], REAL_EVIDENCE, true));
    }
}

// Platform claims stay honest: nothing pfSense- or CARP-related is complete
// while no such device has been available.
foreach ($roadmap['items'] as $it) {
    if (preg_match('/pfsense|carp|\bha\./i', $it['id'] . ' ' . $it['title'])) {
        check("{$it['id']}: no pfSense/CARP item is complete without a device", $it['status'] !== 'complete');
    }
}
$tenant = array_values(array_filter($roadmap['items'], fn($i) => $i['id'] === 'msp.tenant_logins'))[0] ?? null;
check('tenant isolation is not claimed', $tenant !== null && $tenant['status'] === 'deferred');

// --- Inflation is refused ---------------------------------------------------
$base = [
    'id' => 'x.item', 'category' => $catIds[0], 'title' => 'X', 'note' => 'n',
    'implementation' => ['README.md'], 'tests' => ['tests/security_test.php'],
];
$with = function (array $item) use ($roadmap): array {
    $r = $roadmap;
    $r['items'][] = $item;
    return validate($r);
};
check('complete with only CI-simulated evidence is refused',
    has($with($base + ['status' => 'complete', 'evidence' => 'integration']), 'complete needs real-device evidence'));
check('complete with only unit tests is refused',
    has($with($base + ['status' => 'complete', 'evidence' => 'unit']), 'complete needs real-device evidence'));
check('complete without a test is refused',
    has($with(['tests' => []] + $base + ['status' => 'complete', 'evidence' => 'production']), 'complete needs at least one test'));
check('complete citing a test CI does not run is refused',
    has($with(['tests' => ['tests/bootstrap.php']] + $base + ['status' => 'complete', 'evidence' => 'production']), 'is not run by .github/workflows/ci.yml'));
check('awaiting verification without a test is refused',
    has($with(['tests' => []] + $base + ['status' => 'awaiting_verification', 'evidence' => 'integration']), 'awaiting_verification needs at least one test'));
check('a planned item cannot claim production evidence',
    has($with($base + ['status' => 'planned', 'evidence' => 'production']), 'cannot claim real-device evidence'));
check('deferred without a reason is refused',
    has($with($base + ['status' => 'deferred', 'evidence' => 'none']), "deferred needs a 'reason'"));
check('blocked without a reason is refused',
    has($with($base + ['status' => 'blocked', 'evidence' => 'none']), "blocked needs a 'reason'"));
check('an implementation path that does not exist is refused',
    has($with(['implementation' => ['no/such/file.php']] + $base + ['status' => 'partial', 'evidence' => 'none']), 'path does not exist'));
check('an unknown status is refused',
    has($with($base + ['status' => 'done', 'evidence' => 'production']), "unknown status 'done'"));
$dup = $roadmap;
$dup['items'][] = $roadmap['items'][0];
check('duplicate item ids are refused', has(validate($dup), 'duplicate id'));

// --- Arithmetic ---------------------------------------------------------------
$s = stats($roadmap);
check('percent is complete / every tracked item, rounded down', $s['percent'] === intdiv($s['complete'] * 100, $s['total']));
check('status counts add up to the total', array_sum($s['counts']) === $s['total']);
check('evidence counts add up to the total', array_sum($s['evidence']) === $s['total']);
check('category totals add up to the total', array_sum(array_column($s['categories'], 'total')) === $s['total']);
check('pct() rounds down', pct(2, 3) === 66 && pct(0, 0) === 0 && pct(3, 3) === 100);

// Planned and deferred items count against completion: removing unfinished
// work must lower the denominator only by being visible.
$fewer = $roadmap;
$fewer['items'] = array_values(array_filter($roadmap['items'], fn($i) => $i['status'] !== 'planned'));
check('dropping planned items would raise the percentage (which is why removal is refused)',
    stats($fewer)['percent'] >= $s['percent']);

// --- Generated files ----------------------------------------------------------
$a = generate($roadmap);
$b = generate($roadmap);
check('generation is deterministic', $a === $b);
foreach ($a as $file => $content) {
    check("{$file} is current (run php scripts/dev_status.php)", @file_get_contents(ROOT . '/' . $file) === $content);
}
foreach (['docs/dev-status.svg', 'docs/dev-status-dark.svg', 'docs/dev-status-badge.svg'] as $svg) {
    $x = @simplexml_load_string($a[$svg]);
    check("{$svg} is well-formed XML", $x !== false);
}
check('light and dark indicators differ', $a['docs/dev-status.svg'] !== $a['docs/dev-status-dark.svg']);
check('the dark indicator uses a dark background', str_contains($a['docs/dev-status-dark.svg'], 'fill="#0d1117"'));
$json = json_decode($a['docs/dev-status.json'], true);
check('dev-status.json carries completion and the evidence split',
    isset($json['completion']['percent'], $json['evidence']['production'], $json['realFirewallVerified']) && count($json['categories']) === 20);
check('README carries the generated block once', substr_count($a['README.md'], '<!-- dev-status:start') === 1);
check('nothing generated depends on the clock', !str_contains($a['ROADMAP.md'], date('Y-m-d H:')));

// --- Reconciliation -----------------------------------------------------------
$rc = 0;
git('cat-file -e HEAD:' . ROADMAP_JSON, $rc);
if ($rc === 0) {
    $headRoadmap = load_roadmap(git('show HEAD:' . ROADMAP_JSON), 'HEAD');
    $removed = $headRoadmap;
    $gone = array_shift($removed['items']);
    check('removing an item fails reconciliation',
        has(reconcile('HEAD', 'HEAD', $removed), "item {$gone['id']} was removed"));
    check('an unchanged range reconciles', reconcile('HEAD', 'HEAD', $headRoadmap) === []);
} else {
    echo "skip: HEAD has no docs/roadmap.json yet (reconciliation checks run once it is committed)\n";
}
check('tests and docs are not product code', !preg_match(RELEVANT, 'tests/x_test.php') && !preg_match(RELEVANT, 'docs/a.md'));
check('pages, inc/ and the agent are product code',
    preg_match(RELEVANT, 'firewalls.php') && preg_match(RELEVANT, 'inc/alerting.php') && preg_match(RELEVANT, 'plugin/os-opnmanager-agent/Makefile'));
check('version bookkeeping is not product code', (bool)preg_match(NOT_RELEVANT, 'inc/version.php'));

echo "\n{$passed} passed, {$failed} failed\n";
exit($failed === 0 ? 0 : 1);
