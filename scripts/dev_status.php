<?php
/**
 * Development status: one feature inventory, three indicators, every view generated from it.
 *
 *   php scripts/dev_status.php                     validate docs/roadmap.json and regenerate
 *   php scripts/dev_status.php --check             validate; exit 1 if any generated file is stale
 *   php scripts/dev_status.php --reconcile B H     roadmap reconciliation for the commits B..H
 *   php scripts/dev_status.php --summary           Markdown summary (for $GITHUB_STEP_SUMMARY)
 *
 * docs/roadmap.json is the only hand-edited input. Generated from it: ROADMAP.md,
 * docs/dev-status.json, docs/dev-status.svg, docs/dev-status-dark.svg, the three badges
 * (docs/dev-status-badge.svg, docs/dev-status-testing-badge.svg,
 * docs/dev-status-readiness-badge.svg) and the block between the dev-status markers in README.md.
 *
 * Output depends only on the repository (roadmap.json, VERSION, ci.yml), never on the clock,
 * so regenerating an unchanged tree is a no-op and CI can demand byte equality.
 *
 * Methodology (docs/DEVELOPMENT_STATUS.md). Each item carries independent fields:
 *   scope        current | future | validation   only `current` items enter the percentages
 *   development  complete 100 | substantial 75 | partial 50 | early 25 | none 0
 *   testLevel    integration 50 | unit 25 | none 0      backed by tests that ci.yml runs
 *   validation   production 50 | lab 50 | none 0        a real firewall or the real installation
 *   readiness    ready | not_ready                      ready needs all of the above
 * Development = development credit / current items. Testing & validation = (test credit +
 * validation credit) / current items. Production readiness = ready / current items.
 * All three round down. Untested work is not incomplete; it is untested, and only the
 * second and third figures say so.
 */

declare(strict_types=1);

const ROOT = __DIR__ . '/..';
const ROADMAP_JSON = 'docs/roadmap.json';
const SCHEMA = 2;

const SCOPES = [
    'current'    => ['Current release', 'Counts toward all three indicators.'],
    'future'     => ['Future', 'A later release, an optional enhancement or a long-term idea. Listed, never counted.'],
    'validation' => ['Validation prerequisite', 'Equipment or a test campaign, not a feature. Its absence already lowers the testing and readiness figures of the items it would validate, so counting it again would be double counting.'],
];

const DEVELOPMENT = [
    'complete'    => [100, 'Complete', 'All functionality is implemented. Minor bugs, cosmetic issues and missing tests do not reduce this.'],
    'substantial' => [75, 'Substantially implemented', 'Works for its main purpose; a secondary part is missing.'],
    'partial'     => [50, 'Partially implemented', 'Part of the functionality works; a significant part is missing.'],
    'early'       => [25, 'Early implementation', 'Groundwork only (storage, UI or scaffolding); the core function is missing.'],
    'none'        => [0, 'Not started', 'No working code.'],
];

const TEST_LEVELS = [
    'integration' => [50, 'CI integration', 'Tests that CI runs against a real MariaDB and the real scripts; the firewall side is a fixture, stub or local process.'],
    'unit'        => [25, 'Unit or fixture', 'Tests that CI runs, of logic with fixtures and mocks only.'],
    'none'        => [0, 'No automated test', 'Nothing in CI exercises it.'],
];

const VALIDATIONS = [
    'production' => [50, 'Production', 'In use on the maintainer\'s own OPNsense firewalls or installation.'],
    'lab'        => [50, 'Lab device', 'A recorded run on a real device outside production.'],
    'none'       => [0, 'Not validated', 'Never run against a real firewall or installation.'],
];

const READINESS = [
    'ready'     => ['Ready', 'Complete, covered by a test CI runs, validated on a real firewall or installation, and not blocked.'],
    'not_ready' => ['Not ready', 'Anything less.'],
];

// Verification classes of a current-release item, in bar order. Derived, never stored.
const CLASSES = [
    'ready'          => ['Production ready', 'Complete, tested in CI and validated on a real firewall or installation.'],
    'validated'      => ['Validated, no CI test', 'Complete and proven in real use, but no automated test guards it (or a known issue holds it back).'],
    'tested'         => ['Tested, not validated', 'Complete and tested in CI; never proven on a real firewall.'],
    'untested'       => ['Implemented, untested', 'Complete; no automated test and no real validation.'],
    'in_development' => ['In development', 'Substantially, partially or early implemented.'],
    'not_started'    => ['Not started', 'In the current release scope, no working code yet.'],
];

const THEMES = [
    'light' => [
        'bg' => '#ffffff', 'border' => '#d0d7de', 'text' => '#1f2328', 'muted' => '#59636e', 'track' => '#eaeef2',
        'ready' => '#1a7f37', 'validated' => '#1b7c83', 'tested' => '#8250df', 'untested' => '#bf8700',
        'in_development' => '#0969da', 'not_started' => '#8c959f',
        'ind_development' => '#1a7f37', 'ind_testing' => '#8250df', 'ind_readiness' => '#0969da',
    ],
    'dark' => [
        'bg' => '#0d1117', 'border' => '#30363d', 'text' => '#e6edf3', 'muted' => '#9198a1', 'track' => '#21262d',
        'ready' => '#3fb950', 'validated' => '#39c5cf', 'tested' => '#a371f7', 'untested' => '#d29922',
        'in_development' => '#4493f8', 'not_started' => '#6e7681',
        'ind_development' => '#3fb950', 'ind_testing' => '#a371f7', 'ind_readiness' => '#4493f8',
    ],
];

const INDICATORS = [
    'development' => ['Development', 'implemented, weighted by stage'],
    'testing'     => ['Testing & validation', 'CI tests plus real-firewall validation'],
    'readiness'   => ['Production readiness', 'complete, tested and validated'],
];

// Paths whose change is "relevant" to the roadmap: product code, the agent, the
// schema. Tests, docs, CI and the version bookkeeping are not.
const RELEVANT = '#^(inc|api|ajax|cron|agent|plugin|database/migrations|tools|deploy|src|config|development)/|^[^/]+\.(php|sh)$|^downloads/plugins/[^/]+\.sh$|^scripts/(?!ci/|dev_status\.php$)#';
const NOT_RELEVANT = '#^inc/version\.php$|\.md$#';

// ---------------------------------------------------------------------------

function fail(string $msg): never { fwrite(STDERR, "dev-status: $msg\n"); exit(1); }
function rd(string $rel): string { $s = @file_get_contents(ROOT . '/' . $rel); if ($s === false) fail("cannot read $rel"); return $s; }
function h(string $s): string { return htmlspecialchars($s, ENT_QUOTES | ENT_XML1, 'UTF-8'); }
function cell(string $s): string { return str_replace(['|', "\n"], ['\\|', ' '], $s); }
function pct(int $n, int $d): int { return $d === 0 ? 0 : intdiv($n * 100, $d); }

function load_roadmap(string $json, string $where): array
{
    $r = json_decode($json, true);
    if (!is_array($r)) fail("$where is not valid JSON: " . json_last_error_msg());
    return $r;
}

/** The verification class of a current-release item. */
function item_class(array $it): string
{
    $d = $it['development'];
    if ($d === 'none') return 'not_started';
    if ($d !== 'complete') return 'in_development';
    if ($it['readiness'] === 'ready') return 'ready';
    if ($it['validation'] !== 'none') return 'validated';
    if ($it['testLevel'] !== 'none') return 'tested';
    return 'untested';
}

/** @return string[] problems */
function validate(array $r): array
{
    $p = [];
    $ci = @file_get_contents(ROOT . '/.github/workflows/ci.yml') ?: '';
    foreach (['schema', 'product', 'asOf', 'categories', 'items'] as $k) {
        if (!isset($r[$k])) $p[] = "missing top-level key '$k'";
    }
    if ($p) return $p;
    if ($r['schema'] !== SCHEMA) $p[] = 'schema must be ' . SCHEMA;
    if (!preg_match('/^\d{4}-\d{2}-\d{2}$/', (string)$r['asOf'])) $p[] = 'asOf must be YYYY-MM-DD';

    $cats = [];
    foreach ($r['categories'] as $c) {
        if (!isset($c['id'], $c['title'])) { $p[] = 'category without id/title'; continue; }
        if (isset($cats[$c['id']])) $p[] = "duplicate category {$c['id']}";
        $cats[$c['id']] = 0;
    }
    $ids = [];
    $current = 0;
    foreach ($r['items'] as $i => $it) {
        $id = $it['id'] ?? "#$i";
        $where = "item $id";
        if (!isset($it['id']) || !preg_match('/^[a-z0-9]+(\.[a-z0-9_]+)+$/', $it['id'])) $p[] = "$where: id must look like area.name";
        if (isset($ids[$id])) $p[] = "$where: duplicate id";
        $ids[$id] = true;
        foreach (['category', 'title', 'scope', 'development', 'testLevel', 'validation', 'readiness', 'note'] as $k) {
            if (!isset($it[$k]) || $it[$k] === '') $p[] = "$where: missing '$k'";
        }
        if (isset($it['status']) || isset($it['evidence'])) $p[] = "$where: 'status'/'evidence' are schema 1; use development, testLevel, validation, readiness";
        if (!isset($cats[$it['category'] ?? ''])) { $p[] = "$where: unknown category"; } else { $cats[$it['category']]++; }
        $sc = $it['scope'] ?? '';
        $dv = $it['development'] ?? '';
        $tl = $it['testLevel'] ?? '';
        $va = $it['validation'] ?? '';
        $rd = $it['readiness'] ?? '';
        if (!isset(SCOPES[$sc])) $p[] = "$where: unknown scope '$sc'";
        if (!isset(DEVELOPMENT[$dv])) $p[] = "$where: unknown development '$dv'";
        if (!isset(TEST_LEVELS[$tl])) $p[] = "$where: unknown testLevel '$tl'";
        if (!isset(VALIDATIONS[$va])) $p[] = "$where: unknown validation '$va'";
        if (!isset(READINESS[$rd])) $p[] = "$where: unknown readiness '$rd'";
        if ($sc === 'current') $current++;

        $impl = $it['implementation'] ?? [];
        $tests = $it['tests'] ?? [];
        foreach (array_merge($impl, $tests, isset($it['docs']) ? [$it['docs']] : []) as $f) {
            if (!file_exists(ROOT . '/' . $f)) $p[] = "$where: path does not exist: $f";
        }
        foreach ($tests as $t) {
            // An invocation, not a mention: comments in ci.yml name files too.
            if (!preg_match('#^\s*(?:run:\s*)?(?:php|python3)(?:\s+-\S+)*\s+' . preg_quote($t, '#') . '\b#m', $ci)) {
                $p[] = "$where: $t is not run by .github/workflows/ci.yml";
            }
        }

        // Evidence rules: every claim above zero has to point at something.
        if ($dv !== 'none' && $dv !== '' && !$impl) $p[] = "$where: development '$dv' needs the implementation paths that exist";
        if ($tl !== 'none' && !$tests) $p[] = "$where: testLevel '$tl' needs tests that CI runs";
        if ($tl === 'none' && $tests) $p[] = "$where: has tests, so testLevel cannot be 'none'";
        if ($dv === 'none' && $tl !== 'none') $p[] = "$where: nothing is built, so nothing can be tested";
        if ($dv === 'none' && $va !== 'none') $p[] = "$where: nothing is built, so nothing can be validated";
        if ($rd === 'ready') {
            if ($sc !== 'current') $p[] = "$where: only a current-release item can be ready";
            if ($dv !== 'complete') $p[] = "$where: ready needs development 'complete'";
            if ($tl === 'none') $p[] = "$where: ready needs a test that CI runs";
            if ($va === 'none') $p[] = "$where: ready needs validation on a real firewall or installation";
            if (!empty($it['blockedBy'])) $p[] = "$where: a blocked item cannot be ready";
        }
        if (in_array($sc, ['future', 'validation'], true) && trim((string)($it['reason'] ?? '')) === '') {
            $p[] = "$where: a $sc item needs a 'reason' (why it is outside the current release)";
        }
        if (array_key_exists('blockedBy', $it) && trim((string)$it['blockedBy']) === '') $p[] = "$where: blockedBy cannot be empty";
    }
    foreach ($cats as $c => $n) if ($n === 0) $p[] = "category $c has no items";
    if ($current === 0) $p[] = 'no current-release items';
    return $p;
}

/** Indicator credits over a set of current-release items. */
function indicators(array $items): array
{
    $n = count($items);
    $dev = $test = $ready = 0;
    foreach ($items as $it) {
        $dev += DEVELOPMENT[$it['development']][0];
        $test += TEST_LEVELS[$it['testLevel']][0] + VALIDATIONS[$it['validation']][0];
        $ready += $it['readiness'] === 'ready' ? 100 : 0;
    }
    return [
        'development' => ['percent' => $n ? intdiv($dev, $n) : 0, 'credit' => $dev, 'max' => $n * 100],
        'testing'     => ['percent' => $n ? intdiv($test, $n) : 0, 'credit' => $test, 'max' => $n * 100],
        'readiness'   => ['percent' => $n ? intdiv($ready, $n) : 0, 'credit' => $ready, 'max' => $n * 100],
    ];
}

function counts_of(array $items, string $key, array $keys): array
{
    $c = array_fill_keys(array_keys($keys), 0);
    foreach ($items as $it) $c[$it[$key]]++;
    return $c;
}

function stats(array $r): array
{
    $current = array_values(array_filter($r['items'], fn($i) => $i['scope'] === 'current'));
    foreach ($current as &$it) $it['class'] = item_class($it);
    unset($it);
    $cats = [];
    foreach ($r['categories'] as $c) {
        $in = array_values(array_filter($current, fn($i) => $i['category'] === $c['id']));
        $all = array_filter($r['items'], fn($i) => $i['category'] === $c['id']);
        $cats[] = [
            'id' => $c['id'], 'title' => $c['title'],
            'current' => count($in), 'tracked' => count($all),
            'future' => count(array_filter($all, fn($i) => $i['scope'] === 'future')),
            'classes' => counts_of($in, 'class', CLASSES),
            'indicators' => indicators($in),
        ];
    }
    return [
        'version' => trim(rd('VERSION')),
        'tracked' => count($r['items']),
        'current' => count($current),
        'scopes' => counts_of($r['items'], 'scope', SCOPES),
        'indicators' => indicators($current),
        'classes' => counts_of($current, 'class', CLASSES),
        'development' => counts_of($current, 'development', DEVELOPMENT),
        'testLevels' => counts_of($current, 'testLevel', TEST_LEVELS),
        'validations' => counts_of($current, 'validation', VALIDATIONS),
        'categories' => $cats,
    ];
}

// --- SVG --------------------------------------------------------------------

function bar(array $counts, int $total, float $x, float $y, float $w, float $hgt, array $t, string $rx, bool $titles): string
{
    $out = sprintf('<rect x="%.1f" y="%.1f" width="%.1f" height="%.1f" rx="%s" fill="%s"/>', $x, $y, $w, $hgt, $rx, $t['track']);
    if ($total === 0) return $out;
    $cx = $x;
    foreach (array_keys(CLASSES) as $k) {
        $n = $counts[$k] ?? 0;
        if ($n === 0) continue;
        $sw = $w * $n / $total;
        $title = $titles ? sprintf('<title>%s: %d of %d</title>', h(CLASSES[$k][0]), $n, $total) : '';
        $out .= sprintf('<rect x="%.1f" y="%.1f" width="%.1f" height="%.1f" fill="%s">%s</rect>', $cx, $y, $sw, $hgt, $t[$k], $title);
        $cx += $sw;
    }
    return $out;
}

function meter(int $percent, float $x, float $y, float $w, float $hgt, string $color, array $t): string
{
    return sprintf('<rect x="%.1f" y="%.1f" width="%.1f" height="%.1f" rx="3" fill="%s"/>', $x, $y, $w, $hgt, $t['track'])
        . ($percent > 0 ? sprintf('<rect x="%.1f" y="%.1f" width="%.1f" height="%.1f" rx="3" fill="%s"/>', $x, $y, $w * $percent / 100, $hgt, $color) : '');
}

function render_svg(array $r, array $s, string $theme): string
{
    $t = THEMES[$theme];
    $W = 880;
    $catTop = 330;
    $row = 24;
    $H = $catTop + count($s['categories']) * $row + 44;
    $ind = $s['indicators'];
    $desc = sprintf(
        '%s %s, current release of %d items: development %d%%, testing and validation %d%%, production readiness %d%%. %s. %d future items and %d validation prerequisites are listed but not counted.',
        $r['product'], $s['version'], $s['current'], $ind['development']['percent'], $ind['testing']['percent'], $ind['readiness']['percent'],
        implode(', ', array_map(fn($k) => CLASSES[$k][0] . ' ' . $s['classes'][$k], array_keys(CLASSES))),
        $s['scopes']['future'], $s['scopes']['validation']
    );
    $o = [];
    $o[] = sprintf('<svg xmlns="http://www.w3.org/2000/svg" width="%d" height="%d" viewBox="0 0 %d %d" role="img" aria-labelledby="t d" font-family="-apple-system,BlinkMacSystemFont,&quot;Segoe UI&quot;,&quot;Noto Sans&quot;,Helvetica,Arial,sans-serif">', $W, $H, $W, $H);
    $o[] = sprintf('<title id="t">%s development status</title>', h($r['product']));
    $o[] = sprintf('<desc id="d">%s</desc>', h($desc));
    $o[] = sprintf('<rect x="0.5" y="0.5" width="%d" height="%d" rx="10" fill="%s" stroke="%s"/>', $W - 1, $H - 1, $t['bg'], $t['border']);
    $o[] = sprintf('<text x="24" y="38" font-size="18" font-weight="600" fill="%s">Development status</text>', $t['text']);
    $o[] = sprintf('<text x="856" y="38" font-size="13" fill="%s" text-anchor="end">v%s · current release, %d items · as of %s</text>', $t['muted'], h($s['version']), $s['current'], h($r['asOf']));

    // Three independent indicators.
    $i = 0;
    foreach (INDICATORS as $k => [$label, $sub]) {
        $x = 24 + $i * 286;
        $p = $ind[$k]['percent'];
        $o[] = sprintf('<text x="%d" y="72" font-size="12" font-weight="600" fill="%s" letter-spacing="0.4">%s</text>', $x, $t['muted'], h(strtoupper($label)));
        $o[] = sprintf('<text x="%d" y="110" font-size="36" font-weight="600" fill="%s">%d%%</text>', $x, $t['text'], $p);
        $o[] = sprintf('<text x="%d" y="132" font-size="12" fill="%s">%s</text>', $x, $t['muted'], h($sub));
        $o[] = meter($p, $x, 142, 260, 8, $t['ind_' . $k], $t);
        $i++;
    }

    $o[] = sprintf('<text x="24" y="186" font-size="12" font-weight="600" fill="%s" letter-spacing="0.4">CURRENT RELEASE BY VERIFICATION STAGE</text>', $t['muted']);
    $o[] = bar($s['classes'], $s['current'], 24, 196, 832, 16, $t, '4', true);
    $i = 0;
    foreach (CLASSES as $k => [$label]) {
        $lx = 24 + ($i % 3) * 286;
        $ly = 236 + intdiv($i, 3) * 22;
        $o[] = sprintf('<rect x="%d" y="%d" width="10" height="10" rx="2" fill="%s"/>', $lx, $ly - 9, $t[$k]);
        $o[] = sprintf('<text x="%d" y="%d" font-size="12.5" fill="%s">%s <tspan font-weight="600">%d</tspan></text>', $lx + 15, $ly, $t['text'], h($label), $s['classes'][$k]);
        $i++;
    }
    $o[] = sprintf(
        '<text x="24" y="290" font-size="12.5" fill="%s">Not counted: <tspan font-weight="600">%d</tspan> future items · <tspan font-weight="600">%d</tspan> validation prerequisites (a CARP pair, a pfSense device, a recorded test plan)</text>',
        $t['text'], $s['scopes']['future'], $s['scopes']['validation']
    );
    $o[] = sprintf('<text x="24" y="%d" font-size="12" font-weight="600" fill="%s" letter-spacing="0.4">CATEGORIES (current items by stage · development / testing / ready)</text>', $catTop - 8, $t['muted']);
    foreach ($s['categories'] as $n => $c) {
        $y = $catTop + $n * $row + 16;
        $o[] = sprintf('<text x="24" y="%d" font-size="13" fill="%s">%s</text>', $y, $t['text'], h($c['title']));
        $o[] = bar($c['classes'], $c['current'], 370, $y - 9, 330, 10, $t, '2', false);
        $ci = $c['indicators'];
        $txt = $c['current'] === 0 ? 'future only' : sprintf('%d%% / %d%% / %d%%', $ci['development']['percent'], $ci['testing']['percent'], $ci['readiness']['percent']);
        $o[] = sprintf('<text x="856" y="%d" font-size="12" fill="%s" text-anchor="end">%s</text>', $y, $t['muted'], $txt);
    }
    $o[] = sprintf('<text x="24" y="%d" font-size="12" fill="%s">Untested work counts as developed. Only real use on a firewall or the installation counts as validation; simulated CI tests do not.</text>', $H - 18, $t['muted']);
    $o[] = '</svg>';
    return implode("\n", $o) . "\n";
}

function render_badge(string $label, string $value, string $title, string $color): string
{
    $lw = (int)round(strlen($label) * 6.4 + 12);
    $vw = (int)round(strlen($value) * 6.8 + 12);
    $w = $lw + $vw;
    return sprintf(
        '<svg xmlns="http://www.w3.org/2000/svg" width="%1$d" height="20" role="img" aria-label="%2$s: %3$s"><title>%2$s: %3$s (%4$s)</title>'
        . '<clipPath id="r"><rect width="%1$d" height="20" rx="3" fill="#fff"/></clipPath><g clip-path="url(#r)"><rect width="%5$d" height="20" fill="#555"/><rect x="%5$d" width="%6$d" height="20" fill="%7$s"/></g>'
        . '<g fill="#fff" text-anchor="middle" font-family="Verdana,Geneva,DejaVu Sans,sans-serif" font-size="11"><text x="%8$.1f" y="14">%2$s</text><text x="%9$.1f" y="14">%3$s</text></g></svg>' . "\n",
        $w, h($label), h($value), h($title), $lw, $vw, $color, $lw / 2, $lw + $vw / 2
    );
}

// --- Markdown / JSON ---------------------------------------------------------

function anchor(string $id): string { return 'cat-' . $id; }

function headline(array $s): string
{
    $i = $s['indicators'];
    return sprintf('**Development %d%%** · **Testing & validation %d%%** · **Production readiness %d%%**', $i['development']['percent'], $i['testing']['percent'], $i['readiness']['percent']);
}

function render_roadmap_md(array $r, array $s): string
{
    $ind = $s['indicators'];
    $L = [];
    $L[] = "# {$r['product']} roadmap";
    $L[] = '';
    $L[] = '<!-- Generated by scripts/dev_status.php from docs/roadmap.json. Edit that file, never this one. -->';
    $L[] = '';
    $L[] = "Version {$s['version']}, roadmap as of {$r['asOf']}. " . headline($s) . '.';
    $L[] = '';
    $L[] = sprintf('The current release has %d items; %d future items and %d validation prerequisites are listed below but not counted. '
        . 'The three figures are independent: a feature that is built but untested is fully developed and scores nothing for testing; '
        . 'only real use on a firewall or the real installation counts as validation. Method: [docs/DEVELOPMENT_STATUS.md](docs/DEVELOPMENT_STATUS.md).',
        $s['current'], $s['scopes']['future'], $s['scopes']['validation']);
    $L[] = '';
    $L[] = '<picture>';
    $L[] = '  <source media="(prefers-color-scheme: dark)" srcset="docs/dev-status-dark.svg">';
    $L[] = '  <img alt="Development status: three indicators, the current release by verification stage, and each category" src="docs/dev-status.svg" width="880">';
    $L[] = '</picture>';
    $L[] = '';
    $L[] = 'Machine-readable: [docs/dev-status.json](docs/dev-status.json). Source of truth: [docs/roadmap.json](docs/roadmap.json).';
    $L[] = '';
    $L[] = '## The three indicators';
    $L[] = '';
    $L[] = '| Indicator | Value | Credit | How it is calculated |';
    $L[] = '|---|---|---|---|';
    $L[] = sprintf('| Development | %d%% | %d / %d | Per current item: complete 100, substantial 75, partial 50, early 25, not started 0. Testing is not a factor. |', $ind['development']['percent'], $ind['development']['credit'], $ind['development']['max']);
    $L[] = sprintf('| Testing & validation | %d%% | %d / %d | Per current item: CI integration tests 50 or unit/fixture tests 25, plus 50 for validation on a real firewall or installation. |', $ind['testing']['percent'], $ind['testing']['credit'], $ind['testing']['max']);
    $L[] = sprintf('| Production readiness | %d%% | %d / %d | Share of current items that are complete, tested in CI, validated for real and not blocked. |', $ind['readiness']['percent'], $ind['readiness']['credit'], $ind['readiness']['max']);
    $L[] = '';
    $L[] = 'Every figure is rounded down.';
    $L[] = '';
    $L[] = '## Current release by verification stage';
    $L[] = '';
    $L[] = '| Stage | Items | Meaning |';
    $L[] = '|---|---|---|';
    foreach (CLASSES as $k => [$label, $meaning]) $L[] = "| $label | {$s['classes'][$k]} | $meaning |";
    $L[] = '';
    $L[] = sprintf('Development levels: %s. Tests: %s. Validation: %s.',
        implode(', ', array_map(fn($k) => DEVELOPMENT[$k][1] . ' ' . $s['development'][$k], array_keys(DEVELOPMENT))),
        implode(', ', array_map(fn($k) => TEST_LEVELS[$k][1] . ' ' . $s['testLevels'][$k], array_keys(TEST_LEVELS))),
        implode(', ', array_map(fn($k) => VALIDATIONS[$k][1] . ' ' . $s['validations'][$k], array_keys(VALIDATIONS))));
    $L[] = '';
    if (!empty($r['validationScope'])) {
        $L[] = '**What "validated" means here.** ' . $r['validationScope'];
        $L[] = '';
    }
    $L[] = '## By category';
    $L[] = '';
    $L[] = '| Category | Current items | Development | Testing & validation | Production ready | Future (not counted) |';
    $L[] = '|---|---|---|---|---|---|';
    foreach ($s['categories'] as $c) {
        $ci = $c['indicators'];
        $L[] = $c['current'] === 0
            ? sprintf('| [%s](#%s) | 0 | — | — | — | %d |', $c['title'], anchor($c['id']), $c['future'])
            : sprintf('| [%s](#%s) | %d | %d%% | %d%% | %d%% | %d |', $c['title'], anchor($c['id']), $c['current'], $ci['development']['percent'], $ci['testing']['percent'], $ci['readiness']['percent'], $c['future']);
    }
    $L[] = '';
    foreach ($r['categories'] as $cat) {
        $c = null;
        foreach ($s['categories'] as $x) if ($x['id'] === $cat['id']) $c = $x;
        $L[] = sprintf('<a id="%s"></a>', anchor($cat['id']));
        $L[] = "## {$cat['title']}";
        $L[] = '';
        if ($c['current'] > 0) {
            $ci = $c['indicators'];
            $L[] = sprintf('%d current items: development %d%%, testing & validation %d%%, production ready %d%%.', $c['current'], $ci['development']['percent'], $ci['testing']['percent'], $ci['readiness']['percent']);
            $L[] = '';
        }
        $L[] = '| Item | Development | Tests | Validation | Ready | Notes | Test suites |';
        $L[] = '|---|---|---|---|---|---|---|';
        foreach ($r['items'] as $it) {
            if ($it['category'] !== $cat['id']) continue;
            $note = $it['note'];
            if (!empty($it['blockedBy'])) $note .= ' **Blocked:** ' . $it['blockedBy'];
            if (!empty($it['reason'])) $note .= ' **' . ($it['scope'] === 'future' ? 'Future' : 'Not counted') . ':** ' . $it['reason'];
            if (!empty($it['docs'])) $note .= " ([docs]({$it['docs']}))";
            $tests = implode(', ', array_map(fn($f) => sprintf('[%s](%s)', basename($f, '.php'), $f), $it['tests'] ?? []));
            $dev = DEVELOPMENT[$it['development']][1];
            if ($it['scope'] !== 'current') $dev = SCOPES[$it['scope']][0] . ' (not counted)' . ($it['development'] !== 'none' ? ' · ' . $dev : '');
            $L[] = sprintf('| %s <sub>`%s`</sub> | %s | %s | %s | %s | %s | %s |', cell($it['title']), $it['id'], $dev,
                TEST_LEVELS[$it['testLevel']][1], VALIDATIONS[$it['validation']][1], $it['readiness'] === 'ready' ? 'Yes' : 'No', cell($note), $tests ?: '—');
        }
        $L[] = '';
    }
    $L[] = '## Keeping it current';
    $L[] = '';
    $L[] = 'This is a standing rule for every change: features, fixes, security fixes and releases ([CLAUDE.md](CLAUDE.md), [AGENTS.md](AGENTS.md)).';
    $L[] = '';
    $L[] = '1. Edit `docs/roadmap.json` in the same commit as the work: add new features, deficiencies and outstanding work, and update an item\'s development, testLevel, validation or readiness when that changes.';
    $L[] = '2. Run `php scripts/dev_status.php` and commit the regenerated files with it.';
    $L[] = '3. A commit that changes product code without touching the roadmap carries a trailer: `Roadmap: <item-id>` (the item it belongs to, grade unchanged) or `Roadmap: none - <reason>`.';
    $L[] = '4. Moving a current item out of the current release needs a `Roadmap-rescope: <item-id> - <reason>` trailer, so shrinking the scope cannot quietly raise the figures.';
    $L[] = '';
    $L[] = 'CI (`PHP syntax` and `Development status`) runs `--check` and `--reconcile` on every push and pull request. It fails when a generated file is stale, an evidence rule is broken, an item was removed or rescoped without a trailer, or product code changed with no roadmap change and no trailer. `scripts/git-hooks/pre-push` runs the same checks locally.';
    $L[] = '';
    return implode("\n", $L);
}

function render_json(array $r, array $s): string
{
    $out = [
        '$comment' => 'Generated by scripts/dev_status.php from docs/roadmap.json. Do not edit. Method: docs/DEVELOPMENT_STATUS.md.',
        'product' => $r['product'],
        'version' => $s['version'],
        'asOf' => $r['asOf'],
        'roadmap' => 'ROADMAP.md',
        'indicators' => $s['indicators'] + ['rounding' => 'down'],
        'scope' => ['current' => $s['current'], 'future' => $s['scopes']['future'], 'validation' => $s['scopes']['validation'], 'tracked' => $s['tracked']],
        'stages' => $s['classes'],
        'development' => $s['development'],
        'testLevels' => $s['testLevels'],
        'validations' => $s['validations'],
        'method' => [
            'development' => array_map(fn($v) => $v[0], DEVELOPMENT),
            'testLevel' => array_map(fn($v) => $v[0], TEST_LEVELS),
            'validation' => array_map(fn($v) => $v[0], VALIDATIONS),
            'readiness' => 'ready = current scope, development complete, a CI test, real validation, not blocked',
            'counted' => 'current scope only; future items and validation prerequisites are excluded',
        ],
        'categories' => array_map(fn($c) => [
            'id' => $c['id'], 'title' => $c['title'], 'current' => $c['current'], 'future' => $c['future'],
            'development' => $c['indicators']['development']['percent'], 'testing' => $c['indicators']['testing']['percent'],
            'readiness' => $c['indicators']['readiness']['percent'], 'stages' => $c['classes'],
        ], $s['categories']),
        'items' => array_map(fn($it) => [
            'id' => $it['id'], 'category' => $it['category'], 'title' => $it['title'], 'scope' => $it['scope'],
            'development' => $it['development'], 'testLevel' => $it['testLevel'], 'validation' => $it['validation'],
            'readiness' => $it['readiness'], 'stage' => $it['scope'] === 'current' ? item_class($it) : $it['scope'],
        ] + (!empty($it['blockedBy']) ? ['blocked' => true] : []), $r['items']),
    ];
    return json_encode($out, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE) . "\n";
}

function readme_block(array $r, array $s): string
{
    $ind = $s['indicators'];
    $L = [];
    $L[] = '<!-- dev-status:start (generated by scripts/dev_status.php from docs/roadmap.json; do not edit) -->';
    $L[] = '<a href="ROADMAP.md"><picture>';
    $L[] = '  <source media="(prefers-color-scheme: dark)" srcset="docs/dev-status-dark.svg">';
    $L[] = sprintf('  <img alt="Development status: development %d%%, testing and validation %d%%, production readiness %d%%; the current release by verification stage and by category" src="docs/dev-status.svg" width="880">',
        $ind['development']['percent'], $ind['testing']['percent'], $ind['readiness']['percent']);
    $L[] = '</picture></a>';
    $L[] = '';
    $L[] = headline($s) . sprintf(' — current release, %d items.', $s['current']);
    $L[] = '';
    $L[] = 'Stages: ' . implode(' · ', array_map(fn($k) => CLASSES[$k][0] . ' **' . $s['classes'][$k] . '**', array_keys(CLASSES)))
        . sprintf('. Not counted: %d future items and %d validation prerequisites.', $s['scopes']['future'], $s['scopes']['validation']);
    $L[] = '';
    $L[] = 'Development measures what is built, weighted by stage; untested work still counts as built. Testing & validation measures CI tests and real use separately. '
        . 'Validation means two OPNsense 26.7 production firewalls, plus lab runs on one pfSense CE 2.9.2 virtual machine: pfSense Plus, physical pfSense hardware, CARP pairs and OPNsense firewall restores have not been validated.';
    $L[] = '';
    $L[] = '[Full roadmap](ROADMAP.md) · [How the figures are calculated](docs/DEVELOPMENT_STATUS.md) · [docs/dev-status.json](docs/dev-status.json)';
    $L[] = '<!-- dev-status:end -->';
    return implode("\n", $L);
}

function apply_readme(string $readme, string $block): string
{
    $re = '/<!-- dev-status:start.*?<!-- dev-status:end -->/s';
    if (!preg_match($re, $readme)) fail('README.md has no <!-- dev-status:start --> ... <!-- dev-status:end --> markers');
    return preg_replace_callback($re, fn() => $block, $readme, 1);
}

/** @return array<string,string> path => content */
function generate(array $r): array
{
    $s = stats($r);
    $ind = $s['indicators'];
    return [
        'ROADMAP.md' => render_roadmap_md($r, $s),
        'docs/dev-status.json' => render_json($r, $s),
        'docs/dev-status.svg' => render_svg($r, $s, 'light'),
        'docs/dev-status-dark.svg' => render_svg($r, $s, 'dark'),
        'docs/dev-status-badge.svg' => render_badge('development', $ind['development']['percent'] . '%',
            sprintf('%d of %d current items implemented, weighted by stage', $ind['development']['credit'], $ind['development']['max']), '#1a7f37'),
        'docs/dev-status-testing-badge.svg' => render_badge('tested & validated', $ind['testing']['percent'] . '%',
            'CI tests plus real-firewall validation', '#8250df'),
        'docs/dev-status-readiness-badge.svg' => render_badge('production ready', $ind['readiness']['percent'] . '%',
            sprintf('%d of %d current items', intdiv($ind['readiness']['credit'], 100), $s['current']), '#0969da'),
        'README.md' => apply_readme(rd('README.md'), readme_block($r, $s)),
    ];
}

// --- Reconciliation ---------------------------------------------------------

function git(string $args, ?int &$rc = null): string
{
    $out = [];
    exec('git -C ' . escapeshellarg(ROOT) . ' ' . $args . ' 2>/dev/null', $out, $rc);
    return implode("\n", $out);
}

/** @return string[] problems */
function reconcile(string $base, string $head, array $roadmap): array
{
    $p = [];
    $rc = 0;
    git('cat-file -e ' . escapeshellarg($base . '^{commit}'), $rc);
    if ($rc !== 0) return ["base commit $base is not available (fetch full history)"];
    $log = git('log --format=%B%x00 ' . escapeshellarg("$base..$head"));

    $baseJson = git('show ' . escapeshellarg("$base:" . ROADMAP_JSON), $rc);
    if ($rc === 0 && $baseJson !== '') {
        $before = load_roadmap($baseJson, "$base:" . ROADMAP_JSON);
        $now = [];
        foreach ($roadmap['items'] as $it) $now[$it['id']] = $it;
        $rescoped = [];
        if (preg_match_all('/^Roadmap-rescope:[ \t]*([a-z0-9._]+)\s*[-—:]\s*(.{10,})$/mi', $log, $m)) $rescoped = array_flip($m[1]);
        foreach ($before['items'] ?? [] as $it) {
            $id = $it['id'];
            if (!isset($now[$id])) {
                $p[] = "item $id was removed. Items are never deleted: move it to scope 'future' with a reason (and a Roadmap-rescope trailer).";
                continue;
            }
            $was = $it['scope'] ?? null;   // null: the base predates schema 2
            if ($was === 'current' && $now[$id]['scope'] !== 'current' && !isset($rescoped[$id])) {
                $p[] = "item $id moved out of the current release without a 'Roadmap-rescope: $id - <reason>' trailer";
            }
            $wasDev = $it['development'] ?? null;
            if ($wasDev !== null && DEVELOPMENT[$wasDev][0] > DEVELOPMENT[$now[$id]['development']][0]) {
                echo "notice: $id development regressed from $wasDev to {$now[$id]['development']}\n";
            }
            if (($it['readiness'] ?? null) === 'ready' && $now[$id]['readiness'] !== 'ready') {
                echo "notice: $id is no longer production ready\n";
            }
        }
    }

    $files = array_filter(explode("\n", git('diff --name-only ' . escapeshellarg($base) . ' ' . escapeshellarg($head))));
    $relevant = array_values(array_filter($files, fn($f) => preg_match(RELEVANT, $f) && !preg_match(NOT_RELEVANT, $f)));
    if (!$relevant) { echo "reconcile: no product code changed in $base..$head\n"; return $p; }
    if (in_array(ROADMAP_JSON, $files, true)) { echo "reconcile: product code and docs/roadmap.json both changed\n"; return $p; }

    $ids = array_column($roadmap['items'], 'id');
    $ok = false;
    foreach (preg_split('/^Roadmap:[ \t]*/mi', $log) as $n => $chunk) {
        if ($n === 0) continue;
        $val = trim(strtok($chunk, "\n"));
        if (preg_match('/^none\s*[-—:]\s*(.{10,})$/iu', $val)) { $ok = true; continue; }
        $named = array_filter(array_map('trim', explode(',', $val)));
        $unknown = array_diff($named, $ids);
        if ($named && !$unknown) { $ok = true; } else { $p[] = "trailer 'Roadmap: $val' names no known item (unknown: " . implode(', ', $unknown) . ')'; }
    }
    if (!$ok) {
        $p[] = "product code changed in $base..$head but docs/roadmap.json did not, and no commit has a 'Roadmap: <item-id>' or 'Roadmap: none - <reason>' trailer.\n"
            . "  changed: " . implode(', ', array_slice($relevant, 0, 12)) . (count($relevant) > 12 ? ', ...' : '');
    }
    return $p;
}

// --- Main -------------------------------------------------------------------

// Included by tests/dev_status_test.php for its functions; run only as a script.
if (PHP_SAPI !== 'cli' || realpath($_SERVER['argv'][0] ?? '') !== realpath(__FILE__)) {
    return;
}

$args = array_slice($_SERVER['argv'], 1);
$mode = $args[0] ?? '--write';
$roadmap = load_roadmap(rd(ROADMAP_JSON), ROADMAP_JSON);
$problems = validate($roadmap);
if ($problems) {
    fwrite(STDERR, "docs/roadmap.json breaks the evidence rules:\n  - " . implode("\n  - ", $problems) . "\n");
    exit(1);
}

switch ($mode) {
    case '--write':
        foreach (generate($roadmap) as $f => $c) {
            if (@file_get_contents(ROOT . '/' . $f) !== $c) { file_put_contents(ROOT . '/' . $f, $c); echo "updated $f\n"; }
        }
        $s = stats($roadmap);
        $i = $s['indicators'];
        echo "development {$i['development']['percent']}% · testing & validation {$i['testing']['percent']}% · production readiness {$i['readiness']['percent']}% ({$s['current']} current items)\n";
        exit(0);

    case '--check':
        $stale = [];
        foreach (generate($roadmap) as $f => $c) {
            if (@file_get_contents(ROOT . '/' . $f) !== $c) $stale[] = $f;
        }
        if ($stale) {
            fwrite(STDERR, "Development status is out of date: " . implode(', ', $stale) . "\nRun: php scripts/dev_status.php and commit the result with the change.\n");
            exit(1);
        }
        echo "Development status is current.\n";
        exit(0);

    case '--reconcile':
        if (count($args) !== 3) fail('usage: --reconcile <base> <head>');
        $p = reconcile($args[1], $args[2], $roadmap);
        if ($p) {
            fwrite(STDERR, "Roadmap reconciliation failed:\n  - " . implode("\n  - ", $p) . "\nSee ROADMAP.md#keeping-it-current\n");
            exit(1);
        }
        echo "Roadmap reconciled.\n";
        exit(0);

    case '--summary':
        $s = stats($roadmap);
        echo '## ' . str_replace('**', '', headline($s)) . "\n\n";
        echo "Current release: {$s['current']} items. Not counted: {$s['scopes']['future']} future, {$s['scopes']['validation']} validation prerequisites.\n\n";
        echo "| Stage | Items |\n|---|---|\n";
        foreach (CLASSES as $k => [$label]) echo "| $label | {$s['classes'][$k]} |\n";
        echo "\n| Category | Current | Development | Testing & validation | Ready |\n|---|---|---|---|---|\n";
        foreach ($s['categories'] as $c) {
            $ci = $c['indicators'];
            echo "| {$c['title']} | {$c['current']} | {$ci['development']['percent']}% | {$ci['testing']['percent']}% | {$ci['readiness']['percent']}% |\n";
        }
        exit(0);

    default:
        fail("unknown option $mode");
}
