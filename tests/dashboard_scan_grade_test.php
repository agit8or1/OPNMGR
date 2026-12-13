<?php
/**
 * Health and the scan grade are different measurements.
 *
 * Run with: php tests/dashboard_scan_grade_test.php
 *
 * The fleet view showed a firewall at 100% health whose most recent
 * configuration scan had graded it F, with its management interface reachable
 * from any source on the internet. Neither number was wrong: health is
 * reachability and service state, the grade is what the configuration review
 * concluded. Showing only the first, on the page used to judge the fleet at a
 * glance, meant a confirmed critical finding left no trace anywhere someone
 * would look.
 */

$passed = 0;
$failed = 0;

function check(string $what, bool $ok, string $detail = ''): void
{
    global $passed, $failed;
    if ($ok) { $passed++; return; }
    $failed++;
    echo "FAIL: {$what}\n";
    if ($detail !== '') { echo "      {$detail}\n"; }
}

$root = dirname(__DIR__);
// 3.103.0: the fleet table is the dashboard's inventory widget. The rows come from the data service
// (inc/dashboard/data.php) and are drawn by assets/js/dashboard/widgets.js; every property below is checked there.
$data = (string) @file_get_contents($root . '/inc/dashboard/data.php');
$js   = (string) @file_get_contents($root . '/assets/js/dashboard/widgets.js');
$dcss = (string) @file_get_contents($root . '/assets/css/dashboard.css');
$css  = (string) @file_get_contents($root . '/assets/css/app.css');

check('the data service and the renderer are readable', $data !== '' && $js !== '');

check('the fleet table has a scan column',
    str_contains($js, "scan: { label: 'Scan'"));
check('the column explains that it is not health',
    str_contains($js, "title: 'Grade from the most recent configuration scan. Health and this measure different things.'"),
    'two numbers side by side invite being read as the same measure');

// --- the grade shown must be the latest, and one row per firewall -------------

check('the newest report per firewall is selected',
    str_contains($data, 'SELECT firewall_id, MAX(id) AS id FROM ai_scan_reports GROUP BY firewall_id'),
    'joining ai_scan_reports directly would repeat a firewall once per scan');
check('the join is a LEFT JOIN',
    (bool) preg_match('/LEFT JOIN \(SELECT s1\.firewall_id/', $data),
    'an inner join would drop every firewall that has never been scanned');
check('the grade, score, risk and date all come through',
    str_contains($data, 'r.overall_grade AS scan_grade')
    && str_contains($data, 'r.security_score AS scan_score')
    && str_contains($data, 'r.risk_level AS scan_risk')
    && str_contains($data, 'r.created_at AS scan_at'));

// --- an unscanned firewall must not look like a passing one -------------------

check('a firewall with no scan is marked as such',
    str_contains($js, "title: 'This firewall has never been scanned'"),
    'a blank cell reads as "fine"');
check('it renders a word rather than a grade',
    str_contains($js, "text: 'Not scanned'"));

// --- a grade that may no longer describe the configuration --------------------

check('the age of the scan is considered',
    str_contains($data, "'old' => (time() - strtotime(\$r['scan_at'])) / 86400 > 30"),
    'a grade from months ago describes a configuration that may have changed');
check('a stale grade is visually distinguished (neutral tone and the word "old")',
    str_contains($js, "(r.scan.old ? 'neutral' : t)") && str_contains($js, "(r.scan.old ? ' (old)' : '')"));
check('the date and score are available without leaving the page',
    str_contains($js, "'Security score ' + r.scan.score") && str_contains($js, "', scanned ' + r.scan.at"));

// --- severity must read correctly at a glance --------------------------------

check('A and B read as good',
    str_contains($js, "(g === 'A' || g === 'B') ? 'success'"));
check('C reads as a warning, D and F as bad',
    str_contains($js, "(g === 'C' ? 'warning' : 'danger')"));
check('D and F read as bad, not merely warning',
    !preg_match("/'D'[^\n]*'warn'/", $js));
foreach (['success', 'warning', 'danger', 'neutral'] as $tone) {
    check("the {$tone} grade tone is styled", str_contains($dcss, ".scan-badge.{$tone}") || ($tone === 'neutral' && str_contains($dcss, '.scan-badge.neutral')));
}
check('the grade is legible in dark mode (status tokens per theme)',
    str_contains((string) @file_get_contents($root . '/assets/css/tokens.css'), '--cs-color-status-danger-text')
    && str_contains($dcss, '.scan-badge.danger { color: var(--cs-color-status-danger-text)'));

// --- the grade links to its evidence -----------------------------------------

check('the grade links to the report it came from',
    str_contains($js, "'/ai_reports.php?report_id=' + encodeURIComponent(r.scan.report_id)"),
    'a grade with no way to reach its findings is a number to argue with');
check('the report id is cast',
    str_contains($data, "'report_id' => (int)\$r['scan_report_id']"));
check('clicking the grade does not also navigate to firewall details',
    str_contains($js, "if (e.target.closest('a,button,input,select')) { return; }"),
    'the row opens the firewall, but a click on a link inside it (grade, health) opens only that link');

// --- two columns of the same kind should behave the same way -----------------

check('the health figure links to its detail',
    str_contains($js, "class: 'health-cell', href: '/firewall_health.php?firewall=' + encodeURIComponent(r.id)"));
check('it lands on that firewall rather than the fleet page',
    str_contains($js, 'firewall_health.php?firewall='),
    'firewall_health.php reads ?firewall= to focus one device');
check('clicking it does not also trigger the row navigation',
    str_contains($js, "e.target.closest('a,button,input,select')"),
    'the row navigates to firewall details, which is not the health page');
check('the health link is styled',
    str_contains($dcss, '.health-cell {'));

// --- health had a grade and never showed it ----------------------------------

check('the dashboard takes the whole health report',
    str_contains($data, 'calculateHealthReport($r, $latest)'),
    'calculateHealthScore() returns only the number and discards the grade');
check('the grade is carried onto the row',
    str_contains($data, "'health_grade' => \$r['health_grade']"));
check('it is rendered beside the percentage',
    str_contains($js, "if (r.health_grade) { a.appendChild(h('span', { class: 'health-grade-label tone-text-' + t, text: r.health_grade })); }"),
    'the scan column shows a letter; this one showed only a percentage');
check('the grade is escaped (rendered as text, never HTML)',
    str_contains($js, "text: r.health_grade") && !str_contains($js, 'innerHTML'));
check('its colour follows the same thresholds as the bar',
    str_contains($js, "var t = healthTone(r.health);") && str_contains($js, "h('span', { class: t, style: { width: r.health + '%' } })"),
    'a green bar beside an amber grade would be two verdicts on one number');
check('an empty grade renders nothing rather than an empty badge',
    str_contains($js, 'if (r.health_grade) {'));

check('the health breakdown is the tooltip',
    str_contains($js, 'title: r.health_tip || null') && str_contains($data, "'health_tip' => \$r['health_tip']"),
    'the scan grade explains itself on hover; this one said only "Health checks for ..."');
check('a missing report falls back rather than fataling',
    str_contains($data, "function_exists('buildHealthTooltip') ? (string)buildHealthTooltip(\$report) : ''"));

foreach (['good', 'warn', 'bad'] as $cls) {
    check("the {$cls} health grade is styled (other pages)", str_contains($css, ".health-grade.{$cls}"));
}
check('the health grade is legible in dark mode',
    str_contains($css, '[data-theme="dark"] .health-grade.bad'));

// --- the grade pays its own width --------------------------------------------

check('the health bar has a fixed width, so the grade fits beside it',
    (bool) preg_match('/\.meter \{[^}]*width: 44px/', $dcss),
    'a wider bar plus the percentage plus the grade does not fit its column');
check('the cell does not wrap',
    (bool) preg_match('/\.dt td \{[^}]*white-space: nowrap/', $dcss));

echo "\n{$passed} passed, {$failed} failed\n";
exit($failed === 0 ? 0 : 1);
