<?php
/**
 * Development status: one roadmap, every indicator generated from it.
 *
 *   php scripts/dev_status.php                     validate docs/roadmap.json and regenerate
 *   php scripts/dev_status.php --check             validate; exit 1 if any generated file is stale
 *   php scripts/dev_status.php --reconcile B H     roadmap reconciliation for the commits B..H
 *   php scripts/dev_status.php --summary           Markdown summary (for $GITHUB_STEP_SUMMARY)
 *
 * docs/roadmap.json is the only hand-edited input. Generated from it:
 *   ROADMAP.md, docs/dev-status.json, docs/dev-status.svg, docs/dev-status-dark.svg,
 *   docs/dev-status-badge.svg and the block between the dev-status markers in README.md.
 *
 * Output depends only on the repository (roadmap.json, VERSION, ci.yml) - never on the
 * clock - so regenerating an unchanged tree is a no-op and CI can demand byte equality.
 *
 * The grading rules (enforced here, explained in ROADMAP.md):
 *   - complete               real-device evidence (production or lab) AND at least one test CI runs
 *   - awaiting_verification  implemented and tested in CI, never proven on a real firewall
 *   - partial                implemented in part, or works but untested; the gap is stated
 *   - blocked / deferred     a reason is required
 *   - items are never removed; completion is complete / every tracked item, rounded down
 */

declare(strict_types=1);

const ROOT = __DIR__ . '/..';
const ROADMAP_JSON = 'docs/roadmap.json';

const STATUSES = [
    'complete'              => ['Complete', 'Implemented, covered by a test CI runs, and proven on a real firewall or the real installation.'],
    'awaiting_verification' => ['Awaiting verification', 'Implemented and tested in CI (real database, simulated or stubbed firewall side); never proven on a real firewall.'],
    'partial'               => ['Partial', 'Part of it works, or it works without an automated test. The gap is named in the notes.'],
    'in_progress'           => ['In progress', 'Being built now.'],
    'planned'               => ['Planned', 'Not started.'],
    'blocked'               => ['Blocked', 'Cannot move until something outside the code changes. The reason is recorded.'],
    'deferred'              => ['Deferred', 'Deliberately postponed or out of scope. The reason is recorded.'],
];

// Order of the segments in every stacked bar.
const BAR_ORDER = ['complete', 'awaiting_verification', 'partial', 'in_progress', 'blocked', 'planned', 'deferred'];

const EVIDENCE = [
    'production'  => ['Real firewall / production', 'In use on the maintainer\'s own OPNsense firewalls or installation.'],
    'lab'         => ['Real device, lab run', 'A recorded run on a real device outside production.'],
    'integration' => ['CI integration (simulated firewall)', 'CI against a real MariaDB and the real scripts; the firewall side is a fixture, stub or local process.'],
    'unit'        => ['Unit or fixture tests', 'Logic tested with fixtures and mocks only.'],
    'none'        => ['No automated test', 'Nothing exercises it automatically.'],
];

const REAL_EVIDENCE = ['production', 'lab'];

const THEMES = [
    'light' => [
        'bg' => '#ffffff', 'border' => '#d0d7de', 'text' => '#1f2328', 'muted' => '#59636e', 'track' => '#eaeef2',
        'complete' => '#1a7f37', 'awaiting_verification' => '#8250df', 'partial' => '#bf8700', 'in_progress' => '#0969da',
        'blocked' => '#cf222e', 'planned' => '#8c959f', 'deferred' => '#d0d7de',
    ],
    'dark' => [
        'bg' => '#0d1117', 'border' => '#30363d', 'text' => '#e6edf3', 'muted' => '#9198a1', 'track' => '#21262d',
        'complete' => '#3fb950', 'awaiting_verification' => '#a371f7', 'partial' => '#d29922', 'in_progress' => '#4493f8',
        'blocked' => '#f85149', 'planned' => '#6e7681', 'deferred' => '#3d444d',
    ],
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

/** @return string[] problems */
function validate(array $r): array
{
    $p = [];
    $ci = @file_get_contents(ROOT . '/.github/workflows/ci.yml') ?: '';
    foreach (['schema', 'product', 'asOf', 'categories', 'items'] as $k) {
        if (!isset($r[$k])) $p[] = "missing top-level key '$k'";
    }
    if ($p) return $p;
    if (!preg_match('/^\d{4}-\d{2}-\d{2}$/', (string)$r['asOf'])) $p[] = 'asOf must be YYYY-MM-DD';

    $cats = [];
    foreach ($r['categories'] as $c) {
        if (!isset($c['id'], $c['title'])) { $p[] = 'category without id/title'; continue; }
        if (isset($cats[$c['id']])) $p[] = "duplicate category {$c['id']}";
        $cats[$c['id']] = 0;
    }
    $ids = [];
    foreach ($r['items'] as $i => $it) {
        $id = $it['id'] ?? "#$i";
        $where = "item $id";
        if (!isset($it['id']) || !preg_match('/^[a-z0-9]+(\.[a-z0-9_]+)+$/', $it['id'])) $p[] = "$where: id must look like area.name";
        if (isset($ids[$id])) $p[] = "$where: duplicate id";
        $ids[$id] = true;
        foreach (['category', 'title', 'status', 'evidence', 'note'] as $k) {
            if (!isset($it[$k]) || $it[$k] === '') $p[] = "$where: missing '$k'";
        }
        if (!isset($cats[$it['category'] ?? ''])) { $p[] = "$where: unknown category"; } else { $cats[$it['category']]++; }
        $st = $it['status'] ?? '';
        $ev = $it['evidence'] ?? '';
        if (!isset(STATUSES[$st])) $p[] = "$where: unknown status '$st'";
        if (!isset(EVIDENCE[$ev])) $p[] = "$where: unknown evidence '$ev'";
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
        // The honesty rules.
        if ($st === 'complete') {
            if (!in_array($ev, REAL_EVIDENCE, true)) $p[] = "$where: complete needs real-device evidence (production or lab), not '$ev'";
            if (!$impl) $p[] = "$where: complete needs implementation paths";
            if (!$tests) $p[] = "$where: complete needs at least one test that CI runs";
        }
        if ($st === 'awaiting_verification') {
            if (!$impl) $p[] = "$where: awaiting_verification needs implementation paths";
            if (!$tests) $p[] = "$where: awaiting_verification needs at least one test that CI runs";
            if (in_array($ev, REAL_EVIDENCE, true)) $p[] = "$where: real-device evidence with tests is 'complete', not awaiting_verification";
        }
        if (in_array($st, ['partial'], true) && !$impl) $p[] = "$where: partial needs the implementation paths that exist";
        if (in_array($st, ['blocked', 'deferred'], true) && trim((string)($it['reason'] ?? '')) === '') $p[] = "$where: $st needs a 'reason'";
        if (in_array($st, ['planned', 'in_progress', 'blocked', 'deferred'], true) && in_array($ev, REAL_EVIDENCE, true)) {
            $p[] = "$where: $st item cannot claim real-device evidence";
        }
        if ($ev !== 'none' && !$tests && !in_array($ev, REAL_EVIDENCE, true)) $p[] = "$where: evidence '$ev' needs tests";
    }
    foreach ($cats as $c => $n) if ($n === 0) $p[] = "category $c has no items";
    return $p;
}

function stats(array $r): array
{
    $counts = array_fill_keys(array_keys(STATUSES), 0);
    $evid = array_fill_keys(array_keys(EVIDENCE), 0);
    $cats = [];
    foreach ($r['categories'] as $c) {
        $cats[$c['id']] = ['id' => $c['id'], 'title' => $c['title'], 'counts' => array_fill_keys(array_keys(STATUSES), 0), 'total' => 0];
    }
    foreach ($r['items'] as $it) {
        $counts[$it['status']]++;
        $evid[$it['evidence']]++;
        $cats[$it['category']]['counts'][$it['status']]++;
        $cats[$it['category']]['total']++;
    }
    $total = count($r['items']);
    $builtUntested = count(array_filter($r['items'], fn($i) => $i['evidence'] === 'none' && in_array($i['status'], ['complete', 'awaiting_verification', 'partial'], true)));
    foreach ($cats as &$c) {
        $c['complete'] = $c['counts']['complete'];
        $c['percent'] = pct($c['complete'], $c['total']);
    }
    unset($c);
    return [
        'total' => $total,
        'complete' => $counts['complete'],
        'percent' => pct($counts['complete'], $total),
        'counts' => $counts,
        'evidence' => $evid,
        'categories' => array_values($cats),
        'version' => trim(rd('VERSION')),
        'builtUntested' => $builtUntested,
        'notBuilt' => $counts['in_progress'] + $counts['planned'] + $counts['blocked'] + $counts['deferred'],
    ];
}

// --- SVG --------------------------------------------------------------------

function bar(array $counts, int $total, float $x, float $y, float $w, float $hgt, array $t, string $rx, bool $titles): string
{
    $out = sprintf('<rect x="%.1f" y="%.1f" width="%.1f" height="%.1f" rx="%s" fill="%s"/>', $x, $y, $w, $hgt, $rx, $t['track']);
    if ($total === 0) return $out;
    $cx = $x;
    foreach (BAR_ORDER as $s) {
        $n = $counts[$s] ?? 0;
        if ($n === 0) continue;
        $sw = $w * $n / $total;
        $title = $titles ? sprintf('<title>%s: %d of %d</title>', h(STATUSES[$s][0]), $n, $total) : '';
        $out .= sprintf('<rect x="%.1f" y="%.1f" width="%.1f" height="%.1f" fill="%s">%s</rect>', $cx, $y, $sw, $hgt, $t[$s], $title);
        $cx += $sw;
    }
    return $out;
}

function render_svg(array $r, array $s, string $theme): string
{
    $t = THEMES[$theme];
    $W = 880;
    $catTop = 262;
    $row = 24;
    $H = $catTop + count($s['categories']) * $row + 44;
    $real = $s['evidence']['production'] + $s['evidence']['lab'];
    $desc = sprintf(
        '%s %s: %d%% complete, %d of %d roadmap items. %s. %d items with real-firewall or production evidence; %d tested only in CI with a simulated firewall; %d with unit or fixture tests only; %d untested.',
        $r['product'], $s['version'], $s['percent'], $s['complete'], $s['total'],
        implode(', ', array_map(fn($k) => STATUSES[$k][0] . ' ' . $s['counts'][$k], array_keys(STATUSES))),
        $real, $s['evidence']['integration'], $s['evidence']['unit'], $s['evidence']['none']
    );
    $o = [];
    $o[] = sprintf('<svg xmlns="http://www.w3.org/2000/svg" width="%d" height="%d" viewBox="0 0 %d %d" role="img" aria-labelledby="t d" font-family="-apple-system,BlinkMacSystemFont,&quot;Segoe UI&quot;,&quot;Noto Sans&quot;,Helvetica,Arial,sans-serif">', $W, $H, $W, $H);
    $o[] = sprintf('<title id="t">%s development status</title>', h($r['product']));
    $o[] = sprintf('<desc id="d">%s</desc>', h($desc));
    $o[] = sprintf('<rect x="0.5" y="0.5" width="%d" height="%d" rx="10" fill="%s" stroke="%s"/>', $W - 1, $H - 1, $t['bg'], $t['border']);
    $o[] = sprintf('<text x="24" y="38" font-size="18" font-weight="600" fill="%s">Development status</text>', $t['text']);
    $o[] = sprintf('<text x="856" y="38" font-size="13" fill="%s" text-anchor="end">v%s · roadmap as of %s</text>', $t['muted'], h($s['version']), h($r['asOf']));
    $o[] = sprintf('<text x="24" y="88" font-size="40" font-weight="600" fill="%s">%d%%</text>', $t['text'], $s['percent']);
    $lx = 24 + strlen($s['percent'] . '%') * 28 + 16;
    $o[] = sprintf('<text x="%d" y="70" font-size="14" font-weight="600" fill="%s">complete</text>', $lx, $t['text']);
    $o[] = sprintf('<text x="%d" y="89" font-size="13" fill="%s">%d of %d roadmap items verified complete · %d with real-firewall or production evidence</text>', $lx, $t['muted'], $s['complete'], $s['total'], $real);
    $o[] = bar($s['counts'], $s['total'], 24, 106, 832, 18, $t, '4', true);
    // Legend: two rows of four.
    $i = 0;
    foreach (BAR_ORDER as $k) {
        $lx = 24 + ($i % 4) * 208;
        $ly = 146 + intdiv($i, 4) * 22;
        $o[] = sprintf('<rect x="%d" y="%d" width="10" height="10" rx="2" fill="%s"/>', $lx, $ly - 9, $t[$k]);
        $o[] = sprintf('<text x="%d" y="%d" font-size="12.5" fill="%s">%s <tspan font-weight="600">%d</tspan></text>', $lx + 15, $ly, $t['text'], h(STATUSES[$k][0]), $s['counts'][$k]);
        $i++;
    }
    $o[] = sprintf('<text x="24" y="206" font-size="12" font-weight="600" fill="%s" letter-spacing="0.4">EVIDENCE (strongest per item)</text>', $t['muted']);
    $o[] = sprintf(
        '<text x="24" y="228" font-size="12.5" fill="%s">Real firewall or installation <tspan font-weight="600">%d</tspan> · CI with simulated firewall <tspan font-weight="600">%d</tspan> · Unit or fixture only <tspan font-weight="600">%d</tspan> · Built, untested <tspan font-weight="600">%d</tspan> · Not built <tspan font-weight="600">%d</tspan></text>',
        $t['text'], $real, $s['evidence']['integration'], $s['evidence']['unit'], $s['builtUntested'], $s['notBuilt']
    );
    $o[] = sprintf('<text x="24" y="%d" font-size="12" font-weight="600" fill="%s" letter-spacing="0.4">CATEGORIES (complete / tracked)</text>', $catTop - 8, $t['muted']);
    foreach ($s['categories'] as $n => $c) {
        $y = $catTop + $n * $row + 16;
        $o[] = sprintf('<text x="24" y="%d" font-size="13" fill="%s">%s</text>', $y, $t['text'], h($c['title']));
        $o[] = bar($c['counts'], $c['total'], 370, $y - 9, 380, 10, $t, '2', false);
        $o[] = sprintf('<text x="856" y="%d" font-size="12" fill="%s" text-anchor="end">%d/%d · %d%%</text>', $y, $t['muted'], $c['complete'], $c['total'], $c['percent']);
    }
    $o[] = sprintf('<text x="24" y="%d" font-size="12" fill="%s">Complete needs a test CI runs and proof on a real firewall. Simulated, stubbed and fixture tests reach Awaiting verification at most.</text>', $H - 18, $t['muted']);
    $o[] = '</svg>';
    return implode("\n", $o) . "\n";
}

function render_badge(array $s): string
{
    $l = 'development';
    $v = $s['percent'] . '% complete';
    $lw = 82;
    $vw = (int)round(strlen($v) * 6.6 + 12);
    $w = $lw + $vw;
    $color = '#8250df';
    return sprintf(
        '<svg xmlns="http://www.w3.org/2000/svg" width="%1$d" height="20" role="img" aria-label="%2$s: %3$s"><title>%2$s: %3$s (%4$d of %5$d roadmap items)</title>'
        . '<clipPath id="r"><rect width="%1$d" height="20" rx="3" fill="#fff"/></clipPath><g clip-path="url(#r)"><rect width="%6$d" height="20" fill="#555"/><rect x="%6$d" width="%7$d" height="20" fill="%8$s"/></g>'
        . '<g fill="#fff" text-anchor="middle" font-family="Verdana,Geneva,DejaVu Sans,sans-serif" font-size="11"><text x="%9$.1f" y="14">%2$s</text><text x="%10$.1f" y="14">%3$s</text></g></svg>' . "\n",
        $w, $l, $v, $s['complete'], $s['total'], $lw, $vw, $color, $lw / 2, $lw + $vw / 2
    );
}

// --- Markdown / JSON ---------------------------------------------------------

function anchor(string $id): string { return 'cat-' . $id; }

function render_roadmap_md(array $r, array $s): string
{
    $real = $s['evidence']['production'] + $s['evidence']['lab'];
    $L = [];
    $L[] = "# {$r['product']} roadmap";
    $L[] = '';
    $L[] = '<!-- Generated by scripts/dev_status.php from docs/roadmap.json. Edit that file, never this one. -->';
    $L[] = '';
    $L[] = "Version {$s['version']}, roadmap as of {$r['asOf']}. **{$s['percent']}% complete: {$s['complete']} of {$s['total']} items verified complete.** "
        . "$real items have real-firewall or production evidence (a few of those still lack a test and are Partial); the rest are tested only in CI, only with fixtures, or not at all.";
    $L[] = '';
    $L[] = '<picture>';
    $L[] = '  <source media="(prefers-color-scheme: dark)" srcset="docs/dev-status-dark.svg">';
    $L[] = '  <img alt="Development status: progress by status, evidence and category" src="docs/dev-status.svg" width="880">';
    $L[] = '</picture>';
    $L[] = '';
    $L[] = 'Machine-readable: [docs/dev-status.json](docs/dev-status.json). Source of truth: [docs/roadmap.json](docs/roadmap.json).';
    $L[] = '';
    $L[] = '## Status';
    $L[] = '';
    $L[] = '| Status | Items | Meaning |';
    $L[] = '|---|---|---|';
    foreach (STATUSES as $k => [$label, $meaning]) $L[] = "| $label | {$s['counts'][$k]} | $meaning |";
    $L[] = '';
    $L[] = '## Evidence';
    $L[] = '';
    $L[] = 'Each item records the strongest evidence that it works. Real firewall validation and simulated testing are counted separately.';
    $L[] = '';
    $L[] = '| Evidence | Items | Meaning |';
    $L[] = '|---|---|---|';
    foreach (EVIDENCE as $k => [$label, $meaning]) $L[] = "| $label | {$s['evidence'][$k]} | $meaning |";
    $L[] = '';
    if (!empty($r['validationScope'])) {
        $L[] = '**What "real firewall" means here.** ' . $r['validationScope'];
        $L[] = '';
    }
    $L[] = '## By category';
    $L[] = '';
    $L[] = '| Category | Complete | Awaiting verification | Partial | Not started or held | Tracked | % |';
    $L[] = '|---|---|---|---|---|---|---|';
    foreach ($s['categories'] as $c) {
        $held = $c['counts']['in_progress'] + $c['counts']['planned'] + $c['counts']['blocked'] + $c['counts']['deferred'];
        $L[] = sprintf('| [%s](#%s) | %d | %d | %d | %d | %d | %d%% |', $c['title'], anchor($c['id']), $c['complete'], $c['counts']['awaiting_verification'], $c['counts']['partial'], $held, $c['total'], $c['percent']);
    }
    $L[] = '';
    $L[] = '## How an item is graded';
    $L[] = '';
    $L[] = '- **The unit is the roadmap item.** Completion is items verified complete divided by every tracked item, planned, blocked and deferred included, rounded down. Commits, lines of code and releases count for nothing.';
    $L[] = '- **Complete needs a real firewall and a test.** Production use on the maintainer\'s OPNsense firewalls (or a recorded lab run on a real device) *and* at least one test that CI runs. `scripts/dev_status.php` refuses anything else.';
    $L[] = '- **Simulated is not verified.** CI runs against a real MariaDB, but firewalls are fixtures, stubbed `configctl`/`curl`, or a local process. That reaches *Awaiting verification* at most.';
    $L[] = '- **Working but untested is Partial.** Production use without an automated test is recorded as Partial with the gap named.';
    $L[] = '- **Items are never removed.** Something abandoned becomes *Deferred* with a reason, so dropping unfinished work cannot raise the percentage. CI fails a change that deletes an item.';
    $L[] = '- **The roadmap changes with the code.** See [Keeping it current](#keeping-it-current).';
    $L[] = '';
    foreach ($r['categories'] as $cat) {
        $c = null;
        foreach ($s['categories'] as $x) if ($x['id'] === $cat['id']) $c = $x;
        $L[] = sprintf('<a id="%s"></a>', anchor($cat['id']));
        $L[] = "## {$cat['title']}";
        $L[] = '';
        $L[] = "{$c['complete']} of {$c['total']} complete ({$c['percent']}%).";
        $L[] = '';
        $L[] = '| Item | Status | Evidence | Notes | Tests |';
        $L[] = '|---|---|---|---|---|';
        foreach ($r['items'] as $it) {
            if ($it['category'] !== $cat['id']) continue;
            $note = $it['note'];
            if (!empty($it['reason'])) $note .= ' **Reason:** ' . $it['reason'];
            if (!empty($it['docs'])) $note .= " ([docs]({$it['docs']}))";
            $tests = implode(', ', array_map(fn($f) => sprintf('[%s](%s)', basename($f, '.php'), $f), $it['tests'] ?? []));
            $L[] = sprintf('| %s <sub>`%s`</sub> | %s | %s | %s | %s |', cell($it['title']), $it['id'], STATUSES[$it['status']][0], EVIDENCE[$it['evidence']][0], cell($note), $tests ?: '—');
        }
        $L[] = '';
    }
    $L[] = '## Keeping it current';
    $L[] = '';
    $L[] = 'This is a standing rule for every change: features, fixes, security fixes and releases ([CLAUDE.md](CLAUDE.md), [AGENTS.md](AGENTS.md)).';
    $L[] = '';
    $L[] = '1. Edit `docs/roadmap.json` in the same commit as the work: add new features, deficiencies and outstanding work, and move an item\'s status or evidence when that changes.';
    $L[] = '2. Run `php scripts/dev_status.php` and commit the regenerated files with it.';
    $L[] = '3. A commit that changes product code without touching the roadmap carries a trailer: `Roadmap: <item-id>` (the item it belongs to, status unchanged) or `Roadmap: none - <reason>`.';
    $L[] = '';
    $L[] = 'CI (`PHP syntax` and `Development status`) runs `--check` and `--reconcile` on every push and pull request. It fails when a generated file is stale, a rule above is broken, an item was removed, or product code changed with no roadmap change and no trailer. `scripts/git-hooks/pre-push` runs the same checks locally.';
    $L[] = '';
    return implode("\n", $L);
}

function render_json(array $r, array $s): string
{
    $out = [
        '$comment' => 'Generated by scripts/dev_status.php from docs/roadmap.json. Do not edit.',
        'product' => $r['product'],
        'version' => $s['version'],
        'asOf' => $r['asOf'],
        'roadmap' => 'ROADMAP.md',
        'completion' => ['complete' => $s['complete'], 'total' => $s['total'], 'percent' => $s['percent'], 'rounding' => 'down'],
        'counts' => $s['counts'],
        'evidence' => $s['evidence'],
        'realFirewallVerified' => $s['evidence']['production'] + $s['evidence']['lab'],
        'builtUntested' => $s['builtUntested'],
        'notBuilt' => $s['notBuilt'],
        'statuses' => array_map(fn($v) => ['label' => $v[0], 'meaning' => $v[1]], STATUSES),
        'categories' => array_map(fn($c) => [
            'id' => $c['id'], 'title' => $c['title'], 'complete' => $c['complete'], 'total' => $c['total'], 'percent' => $c['percent'], 'counts' => $c['counts'],
        ], $s['categories']),
        'items' => array_map(fn($it) => [
            'id' => $it['id'], 'category' => $it['category'], 'title' => $it['title'], 'status' => $it['status'], 'evidence' => $it['evidence'],
        ], $r['items']),
    ];
    return json_encode($out, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE) . "\n";
}

function readme_block(array $r, array $s): string
{
    $real = $s['evidence']['production'] + $s['evidence']['lab'];
    $cats = $s['categories'];
    usort($cats, fn($a, $b) => [$b['percent'], $a['title']] <=> [$a['percent'], $b['title']]);
    $L = [];
    $L[] = '<!-- dev-status:start (generated by scripts/dev_status.php from docs/roadmap.json; do not edit) -->';
    $L[] = '<a href="ROADMAP.md"><picture>';
    $L[] = '  <source media="(prefers-color-scheme: dark)" srcset="docs/dev-status-dark.svg">';
    $L[] = sprintf('  <img alt="Development status: %d%% complete, %d of %d roadmap items verified complete; progress by status, evidence and category" src="docs/dev-status.svg" width="880">', $s['percent'], $s['complete'], $s['total']);
    $L[] = '</picture></a>';
    $L[] = '';
    $L[] = sprintf('**%d%% complete**: %d of %d roadmap items verified on a real firewall and covered by CI. ', $s['percent'], $s['complete'], $s['total'])
        . implode(' · ', array_map(fn($k) => STATUSES[$k][0] . ' **' . $s['counts'][$k] . '**', BAR_ORDER)) . '.';
    $L[] = '';
    $L[] = sprintf('Evidence: %d items with real-firewall or production evidence, %d tested in CI against a simulated firewall, %d with unit or fixture tests only, %d built but untested, %d not built yet. '
        . 'Real-firewall validation means two OPNsense 26.7 firewalls; pfSense, CARP pairs and firewall restores have not been run on real hardware.',
        $real, $s['evidence']['integration'], $s['evidence']['unit'], $s['builtUntested'], $s['notBuilt']);
    $L[] = '';
    $L[] = '[Full roadmap](ROADMAP.md) · [docs/dev-status.json](docs/dev-status.json) · [How items are graded](ROADMAP.md#how-an-item-is-graded)';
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
    return [
        'ROADMAP.md' => render_roadmap_md($r, $s),
        'docs/dev-status.json' => render_json($r, $s),
        'docs/dev-status.svg' => render_svg($r, $s, 'light'),
        'docs/dev-status-dark.svg' => render_svg($r, $s, 'dark'),
        'docs/dev-status-badge.svg' => render_badge($s),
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

    $baseJson = git('show ' . escapeshellarg("$base:" . ROADMAP_JSON), $rc);
    if ($rc === 0 && $baseJson !== '') {
        $before = load_roadmap($baseJson, "$base:" . ROADMAP_JSON);
        $now = [];
        foreach ($roadmap['items'] as $it) $now[$it['id']] = $it;
        foreach ($before['items'] ?? [] as $it) {
            if (!isset($now[$it['id']])) {
                $p[] = "item {$it['id']} was removed. Items are never deleted: set it to 'deferred' with a reason.";
            } elseif ($it['status'] === 'complete' && $now[$it['id']]['status'] !== 'complete') {
                echo "notice: {$it['id']} regressed from complete to {$now[$it['id']]['status']}\n";
            }
        }
    }

    $files = array_filter(explode("\n", git('diff --name-only ' . escapeshellarg($base) . ' ' . escapeshellarg($head))));
    $relevant = array_values(array_filter($files, fn($f) => preg_match(RELEVANT, $f) && !preg_match(NOT_RELEVANT, $f)));
    if (!$relevant) { echo "reconcile: no product code changed in $base..$head\n"; return $p; }
    if (in_array(ROADMAP_JSON, $files, true)) { echo "reconcile: product code and docs/roadmap.json both changed\n"; return $p; }

    $ids = array_column($roadmap['items'], 'id');
    $log = git('log --format=%B%x00 ' . escapeshellarg("$base..$head"));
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
    fwrite(STDERR, "docs/roadmap.json breaks the grading rules:\n  - " . implode("\n  - ", $problems) . "\n");
    exit(1);
}

switch ($mode) {
    case '--write':
        foreach (generate($roadmap) as $f => $c) {
            if (@file_get_contents(ROOT . '/' . $f) !== $c) { file_put_contents(ROOT . '/' . $f, $c); echo "updated $f\n"; }
        }
        $s = stats($roadmap);
        echo "{$s['percent']}% complete: {$s['complete']} of {$s['total']} items\n";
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
        $real = $s['evidence']['production'] + $s['evidence']['lab'];
        echo "## Development status: {$s['percent']}% ({$s['complete']} of {$s['total']} items verified complete)\n\n";
        echo "| Status | Items |\n|---|---|\n";
        foreach (BAR_ORDER as $k) echo '| ' . STATUSES[$k][0] . " | {$s['counts'][$k]} |\n";
        echo "\nEvidence: $real real firewall or installation · {$s['evidence']['integration']} CI with simulated firewall · {$s['evidence']['unit']} unit or fixture · {$s['builtUntested']} built but untested · {$s['notBuilt']} not built\n\n";
        echo "| Category | Complete | Tracked | % |\n|---|---|---|---|\n";
        foreach ($s['categories'] as $c) echo "| {$c['title']} | {$c['complete']} | {$c['total']} | {$c['percent']}% |\n";
        exit(0);

    default:
        fail("unknown option $mode");
}
