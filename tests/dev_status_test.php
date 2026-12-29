<?php
/**
 * The development status must follow the documented methodology and match the tree.
 *
 * Run with: php tests/dev_status_test.php      (no database needed)
 *
 * scripts/dev_status.php grades docs/roadmap.json into three independent indicators
 * (docs/DEVELOPMENT_STATUS.md). These checks pin the method: development credit by
 * stage regardless of testing, testing and validation credit only where tests CI runs
 * or a real validation exists, readiness only with all of them, future items and
 * validation prerequisites excluded, items never deleted or quietly rescoped, and the
 * committed indicators exactly what the inventory produces.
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

// --- The committed inventory --------------------------------------------------
$problems = validate($roadmap);
check('docs/roadmap.json passes every evidence rule', $problems === [], implode('; ', $problems));
$catIds = array_column($roadmap['categories'], 'id');
check('the twenty-one development categories are tracked (Security Center added in 3.88.0)', count($catIds) === 21);
check('development credits are the documented ones',
    array_map(fn($v) => $v[0], DEVELOPMENT) === ['complete' => 100, 'substantial' => 75, 'partial' => 50, 'early' => 25, 'none' => 0]);
check('test credits are the documented ones',
    array_map(fn($v) => $v[0], TEST_LEVELS) === ['integration' => 50, 'unit' => 25, 'none' => 0]
    && array_map(fn($v) => $v[0], VALIDATIONS) === ['production' => 50, 'lab' => 50, 'none' => 0]);

// Platform claims stay honest. CARP/HA: nothing is validated while no CARP pair has been available. pfSense: since
// 2026-12-23 the owner counts recorded runs on the pfSense CE 2.9.2 lab firewall as validation (decision recorded in
// docs/DEVELOPMENT_STATUS.md), so a pfSense item may claim "lab", never "production" (no production pfSense exists).
foreach ($roadmap['items'] as $it) {
    if (preg_match('/carp|\bha\./i', $it['id'] . ' ' . $it['title'])) {
        check("{$it['id']}: no CARP item claims real validation without a pair", $it['validation'] === 'none' && $it['readiness'] !== 'ready');
    } elseif (preg_match('/pfsense/i', $it['id'] . ' ' . $it['title'])) {
        check("{$it['id']}: a pfSense item claims at most lab validation", in_array($it['validation'], ['none', 'lab'], true));
    }
}
$byId = array_column($roadmap['items'], null, 'id');
// Tenant isolation: OPNManager is staff-only (owner decision, 3.150.0). The 3.149.0 customer portal was removed with no
// option to turn it back on, so msp.tenant_logins is a retired item: future scope with the staff-only reason, nothing
// credited (the code is gone), never ready. The product must match: no portal guard or portal module, the staff-only
// session gate in inc/bootstrap.php, and the retirement suite run by CI in place of the old portal suite. No current
// item may claim customer logins, a customer portal or tenant isolation.
$tl = $byId['msp.tenant_logins'] ?? [];
$root = dirname(__DIR__);
$bootstrapSrc = (string)@file_get_contents($root . '/inc/bootstrap.php');
$ciSrc = (string)@file_get_contents($root . '/.github/workflows/ci.yml');
check('msp.tenant_logins is kept as a retired item: future, staff-only reason, nothing credited',
    ($tl['scope'] ?? '') === 'future' && str_contains((string)($tl['reason'] ?? ''), 'staff-only')
    && ($tl['development'] ?? '') === 'none' && ($tl['testLevel'] ?? '') === 'none' && ($tl['validation'] ?? '') === 'none'
    && ($tl['readiness'] ?? '') !== 'ready');
check('the customer portal is gone from the product and its retirement is tested in CI',
    !str_contains($bootstrapSrc, 'customer_portal_guard(') && str_contains($bootstrapSrc, 'auth_staff_session_guard();')
    && !file_exists($root . '/inc/customer_portal.php') && !is_dir($root . '/inc/portal') && !file_exists($root . '/inc/reports/portal.php')
    && (bool)preg_match('#^\s*php tests/customer_portal_retired_test\.php\b#m', $ciSrc)
    && !preg_match('#^\s*php tests/customer_portal_test\.php\b#m', $ciSrc));
$claims = array_filter($roadmap['items'], fn($it) => $it['scope'] === 'current'
    && preg_match('/tenant isolation|customer portal|customer logins?/i', $it['title']));
check('no current item claims customer logins, a customer portal or tenant isolation', $claims === [],
    implode(', ', array_column($claims, 'id')));
check('GeoIP is not credited as built while nothing enforces it', in_array($byId['policy.geoip']['development'] ?? '', ['early', 'none'], true));

// --- Evidence rules -----------------------------------------------------------
$base = [
    'id' => 'x.item', 'category' => $catIds[0], 'title' => 'X', 'note' => 'n', 'scope' => 'current',
    'development' => 'complete', 'testLevel' => 'integration', 'validation' => 'none', 'readiness' => 'not_ready',
    'implementation' => ['README.md'], 'tests' => ['tests/security_test.php'],
];
$with = function (array $item) use ($roadmap): array {
    $r = $roadmap;
    $r['items'][] = $item;
    return validate($r);
};
check('a complete, tested, unvalidated item is valid', $with($base) === []);
check('a complete item without any test is valid (untested is not incomplete)',
    $with(['testLevel' => 'none', 'tests' => []] + $base) === []);
check('ready without real validation is refused',
    has($with(['readiness' => 'ready'] + $base), 'ready needs validation on a real firewall'));
check('ready without a CI test is refused',
    has($with(['readiness' => 'ready', 'validation' => 'production', 'testLevel' => 'none', 'tests' => []] + $base), 'ready needs a test that CI runs'));
check('ready while not complete is refused',
    has($with(['readiness' => 'ready', 'validation' => 'production', 'development' => 'substantial'] + $base), "ready needs development 'complete'"));
check('ready while blocked is refused',
    has($with(['readiness' => 'ready', 'validation' => 'production', 'blockedBy' => 'needs hardware'] + $base), 'blocked item cannot be ready'));
check('a future item cannot be ready',
    has($with(['readiness' => 'ready', 'validation' => 'production', 'scope' => 'future', 'reason' => 'later release'] + $base), 'only a current-release item can be ready'));
check('a test level without tests is refused',
    has($with(['tests' => []] + $base), "testLevel 'integration' needs tests"));
check('a test CI does not run is refused',
    has($with(['tests' => ['tests/bootstrap.php']] + $base), 'is not run by .github/workflows/ci.yml'));
check('tests declared as none are refused',
    has($with(['testLevel' => 'none'] + $base), "testLevel cannot be 'none'"));
check('development credit needs implementation paths',
    has($with(['implementation' => []] + $base), "development 'complete' needs the implementation paths"));
check('a missing implementation path is refused',
    has($with(['implementation' => ['no/such/file.php']] + $base), 'path does not exist'));
check('an unbuilt item cannot claim validation',
    has($with(['development' => 'none', 'testLevel' => 'none', 'tests' => [], 'implementation' => [], 'validation' => 'production'] + $base), 'nothing can be validated'));
check('an unbuilt item cannot claim tests',
    has($with(['development' => 'none', 'implementation' => []] + $base), 'nothing can be tested'));
check('future items need a reason', has($with(['scope' => 'future'] + $base), "future item needs a 'reason'"));
check('validation prerequisites need a reason', has($with(['scope' => 'validation'] + $base), "validation item needs a 'reason'"));
check('unknown levels are refused', has($with(['development' => 'done'] + $base), "unknown development 'done'"));
check('schema 1 fields are refused', has($with(['status' => 'complete'] + $base), 'schema 1'));
$dup = $roadmap;
$dup['items'][] = $roadmap['items'][0];
check('duplicate item ids are refused', has(validate($dup), 'duplicate id'));

// --- Arithmetic ---------------------------------------------------------------
$s = stats($roadmap);
$cur = array_values(array_filter($roadmap['items'], fn($i) => $i['scope'] === 'current'));
$n = count($cur);
$dev = array_sum(array_map(fn($i) => DEVELOPMENT[$i['development']][0], $cur));
$tst = array_sum(array_map(fn($i) => TEST_LEVELS[$i['testLevel']][0] + VALIDATIONS[$i['validation']][0], $cur));
$rdy = count(array_filter($cur, fn($i) => $i['readiness'] === 'ready'));
check('development = stage credit / current items, rounded down', $s['indicators']['development']['percent'] === intdiv($dev, $n));
check('testing = (test + validation credit) / current items, rounded down', $s['indicators']['testing']['percent'] === intdiv($tst, $n));
check('readiness = ready / current items, rounded down', $s['indicators']['readiness']['percent'] === intdiv($rdy * 100, $n));
check('stage counts add up to the current items', array_sum($s['classes']) === $s['current']);
check('scope counts add up to every tracked item', array_sum($s['scopes']) === count($roadmap['items']));
check('category current counts add up', array_sum(array_column($s['categories'], 'current')) === $s['current']);
check('readiness never exceeds development', $s['indicators']['readiness']['percent'] <= $s['indicators']['development']['percent']);

// The separation the methodology exists for: testing never changes development.
$untested = $roadmap;
foreach ($untested['items'] as &$it) { $it['testLevel'] = 'none'; $it['tests'] = []; $it['validation'] = 'none'; $it['readiness'] = 'not_ready'; }
unset($it);
$su = stats($untested);
check('removing every test and validation leaves development unchanged', $su['indicators']['development']['percent'] === $s['indicators']['development']['percent']);
check('... and drops testing and readiness to zero', $su['indicators']['testing']['percent'] === 0 && $su['indicators']['readiness']['percent'] === 0);

// Future items are excluded: adding one changes nothing.
$more = $roadmap;
$more['items'][] = ['id' => 'x.future', 'category' => $catIds[0], 'title' => 'F', 'note' => 'n', 'scope' => 'future', 'reason' => 'a later release',
    'development' => 'none', 'testLevel' => 'none', 'validation' => 'none', 'readiness' => 'not_ready'];
check('adding a future item does not change any indicator', stats($more)['indicators'] === $s['indicators']);
$moreCur = $roadmap;
$moreCur['items'][] = ['scope' => 'current'] + end($more['items']);
check('adding an unstarted current item lowers development', stats($moreCur)['indicators']['development']['credit'] === $s['indicators']['development']['credit']
    && stats($moreCur)['indicators']['development']['max'] === $s['indicators']['development']['max'] + 100);

// --- Generated files ----------------------------------------------------------
$a = generate($roadmap);
check('generation is deterministic', $a === generate($roadmap));
foreach ($a as $file => $content) {
    check("{$file} is current (run php scripts/dev_status.php)", @file_get_contents(ROOT . '/' . $file) === $content);
}
foreach (['docs/dev-status.svg', 'docs/dev-status-dark.svg', 'docs/dev-status-badge.svg', 'docs/dev-status-testing-badge.svg', 'docs/dev-status-readiness-badge.svg'] as $svg) {
    check("{$svg} is well-formed XML", @simplexml_load_string($a[$svg]) !== false);
}
check('light and dark indicators differ', $a['docs/dev-status.svg'] !== $a['docs/dev-status-dark.svg']);
check('the dark indicator uses a dark background', str_contains($a['docs/dev-status-dark.svg'], 'fill="#0d1117"'));
$json = json_decode($a['docs/dev-status.json'], true);
check('dev-status.json carries three separate indicators',
    isset($json['indicators']['development']['percent'], $json['indicators']['testing']['percent'], $json['indicators']['readiness']['percent']) && count($json['categories']) === 21);
check('dev-status.json carries every item with its own fields',
    count($json['items']) === count($roadmap['items']) && isset($json['items'][0]['development'], $json['items'][0]['testLevel'], $json['items'][0]['validation'], $json['items'][0]['readiness']));
check('README carries the generated block once', substr_count($a['README.md'], '<!-- dev-status:start') === 1);
check('README shows all three badges', str_contains($a['README.md'], 'dev-status-testing-badge.svg') && str_contains($a['README.md'], 'dev-status-readiness-badge.svg'));
check('no single combined percentage is published', !preg_match('/\d+% complete/', $a['README.md'] . $a['ROADMAP.md']));
check('the methodology document exists and states the credits', str_contains(rd('docs/DEVELOPMENT_STATUS.md'), 'Substantially implemented'));
check('nothing generated depends on the clock', !str_contains($a['ROADMAP.md'], date('Y-m-d H:')));

// --- Reconciliation -----------------------------------------------------------
$rc = 0;
git('cat-file -e HEAD:' . ROADMAP_JSON, $rc);
$headRoadmap = $rc === 0 ? load_roadmap(git('show HEAD:' . ROADMAP_JSON), 'HEAD') : null;
if ($headRoadmap !== null && ($headRoadmap['schema'] ?? 1) === SCHEMA) {
    $removed = $headRoadmap;
    $gone = array_shift($removed['items']);
    check('removing an item fails reconciliation', has(reconcile('HEAD', 'HEAD', $removed), "item {$gone['id']} was removed"));
    $rescoped = $headRoadmap;
    $moved = '';
    foreach ($rescoped['items'] as &$it) {
        // Any current item, made unfinished, so the guard is exercised even when every current item is complete.
        if ($it['scope'] === 'current') { $it['development'] = 'partial'; $it['scope'] = 'future'; $it['reason'] = 'moved'; $moved = $it['id']; break; }
    }
    unset($it);
    check('moving an unfinished item out of the current release needs a trailer',
        has(reconcile('HEAD', 'HEAD', $rescoped), "item {$moved} moved out of the current release"));
    check('an unchanged range reconciles', reconcile('HEAD', 'HEAD', $headRoadmap) === []);
} else {
    echo "skip: HEAD has no schema-2 docs/roadmap.json yet (reconciliation checks run once it is committed)\n";
}
check('tests and docs are not product code', !preg_match(RELEVANT, 'tests/x_test.php') && !preg_match(RELEVANT, 'docs/a.md'));
check('pages, inc/ and the agent are product code',
    preg_match(RELEVANT, 'firewalls.php') && preg_match(RELEVANT, 'inc/alerting.php') && preg_match(RELEVANT, 'plugin/os-opnmanager-agent/Makefile'));
check('version bookkeeping is not product code', (bool)preg_match(NOT_RELEVANT, 'inc/version.php'));

echo "\n{$passed} passed, {$failed} failed\n";
exit($failed === 0 ? 0 : 1);
