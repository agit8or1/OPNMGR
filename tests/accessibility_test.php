<?php
/**
 * Accessibility, checked in source (ui.accessibility, 3.122).
 *
 * The axe-core run (scripts/ui_check.js with UI_AXE=1) needs a browser and the demo installation, so CI cannot run it.
 * This suite pins, without a browser, the patterns that run found and that were fixed, so they cannot come back:
 *
 *  - every form control has a programmatic name (label for/wrapping label, aria-label/-labelledby; inputs may use a
 *    placeholder, a select may not);
 *  - every dialog has a name; every close button and every icon-only button or link has one;
 *  - every table header cell has a scope and none is empty;
 *  - aria-label only where a role allows it; no role="listitem" on a link; no positive tabindex; images have alt;
 *  - live regions on the asynchronous status messages that were silent; landmarks on the sign-in pages;
 *  - user-chosen tag colours get readable text (tag_text_class), computed here against WCAG 2.x;
 *  - the axe integration itself: axe-core pinned exactly, no rule disabled globally, every exception documented.
 *
 * Files owned by parallel work are listed in $deferred with the reason; docs/ACCESSIBILITY.md lists what axe found there.
 *
 * Run with: tests/lib/make_test_db.sh && DB_NAME=opnsense_fw_test php tests/accessibility_test.php
 */

require_once __DIR__ . '/bootstrap.php';
require_once TEST_ROOT . '/inc/tag_colour.php';

$R = TEST_ROOT;

// Files temporarily outside the source checks (none since 3.122.0 integrated the parallel branches).
$deferred = [];

exec('cd ' . escapeshellarg($R) . ' && git ls-files --cached --others --exclude-standard "*.php" "assets/js/*.js" "assets/js/**/*.js"', $all);
$sources = [];
foreach (array_unique($all) as $f) {
    if (preg_match('#^(lib|tests|vendor|node_modules|scripts|cron|database|agent|plugin|assets/vendor|downloads)/#', $f) || !is_file("{$R}/{$f}")) {
        continue;
    }
    foreach (array_keys($deferred) as $d) {
        if ($f === $d || (str_ends_with($d, '/') && str_starts_with($f, $d))) {
            continue 2;
        }
    }
    $sources[$f] = (string)file_get_contents("{$R}/{$f}");
}

/**
 * Source with every PHP block replaced by a stable token, so that a tag scanner can read markup that contains PHP.
 * The same code gives the same token (an id written with PHP still matches the label's for="" written the same way).
 */
function a11y_markup(string $s): string
{
    // Newlines inside the block are kept (after the token) so that reported line numbers match the file.
    return (string)preg_replace_callback('/<\?(?:php|=)?.*?(?:\?>|$)/s', fn($m) => 'PHP' . substr(md5($m[0]), 0, 8) . str_repeat("\n", substr_count($m[0], "\n")), $s);
}

/** @return list<array{0:string,1:string,2:int,3:int}> [tag name, attributes, line, byte offset] */
function a11y_tags(string $markup, string $names): array
{
    preg_match_all('/<(' . $names . ')\b((?:[^>"\']|"[^"]*"|\'[^\']*\')*)>/i', $markup, $m, PREG_OFFSET_CAPTURE);
    $out = [];
    foreach ($m[0] as $i => [$tag, $off]) {
        $out[] = [strtolower($m[1][$i][0]), $m[2][$i][0], substr_count(substr($markup, 0, $off), "\n") + 1, $off];
    }
    return $out;
}

$markups = array_map('a11y_markup', $sources);

// ---------------------------------------------------------------------------------------------------
T::group('Form controls have a name');
$unnamed = [];
foreach ($markups as $f => $s) {
    foreach (a11y_tags($s, 'select|textarea|input') as [$tag, $attrs, $line, $off]) {
        if ($tag === 'input' && preg_match('/type=["\'](hidden|submit|button|reset|image)["\']/i', $attrs)) {
            continue;
        }
        if (preg_match('/aria-label(ledby)?=/', $attrs)) {
            continue;
        }
        if (preg_match('/\bid="([^"]+)"/', $attrs, $id) && (str_contains($s, 'for="' . $id[1] . '"') || str_contains($s, "htmlFor = '" . $id[1]))) {
            continue;
        }
        if ($tag !== 'select' && preg_match('/\bplaceholder=/', $attrs)) {
            continue;
        }
        $before = substr($s, max(0, $off - 800), min(800, $off));
        $lo = strrpos($before, '<label');
        $lc = strrpos($before, '</label>');
        if ($lo !== false && ($lc === false || $lc < $lo)) {
            continue;   // inside a <label> that is still open
        }
        $unnamed[] = "{$f}:{$line} <{$tag}>";
    }
}
T::eq([], $unnamed, 'every select, textarea and input has a label, aria-label or aria-labelledby (inputs: or a placeholder)');

// ---------------------------------------------------------------------------------------------------
T::group('Dialogs and buttons have names');
$dialogs = [];
$closes = [];
$iconOnly = [];
foreach ($markups as $f => $s) {
    foreach (a11y_tags($s, 'div') as [$tag, $attrs, $line]) {
        if (!preg_match('/\bclass="([^"]*)"/', $attrs, $c) || !preg_match('/(^|\s)modal(\s|$)/', $c[1])) {
            continue;
        }
        if (preg_match('/aria-labelledby="([^"]+)"/', $attrs, $lb)) {
            if (!str_contains($s, 'id="' . $lb[1] . '"')) {
                $dialogs[] = "{$f}:{$line} (aria-labelledby={$lb[1]} has no element)";
            }
            continue;
        }
        if (!str_contains($attrs, 'aria-label=')) {
            $dialogs[] = "{$f}:{$line}";
        }
    }
    foreach (a11y_tags($s, 'button') as [$tag, $attrs, $line]) {
        if (preg_match('/class="[^"]*\bbtn-close\b/', $attrs) && !preg_match('/aria-label(ledby)?=/', $attrs)) {
            $closes[] = "{$f}:{$line}";
        }
    }
    preg_match_all('/<(button|a)\b((?:[^>"\']|"[^"]*"|\'[^\']*\')*)>\s*(?:<i\b[^>]*>\s*<\/i>|<span[^>]*class="[^"]*\bfa[sbr]?\b[^"]*"[^>]*>\s*<\/span>)\s*<\/\1>/i', $s, $m, PREG_OFFSET_CAPTURE);
    foreach ($m[0] as $i => [$all, $off]) {
        if (!preg_match('/aria-label(ledby)?=|\btitle=/', $m[2][$i][0])) {
            $iconOnly[] = $f . ':' . (substr_count(substr($s, 0, $off), "\n") + 1);
        }
    }
}
T::eq([], $dialogs, 'every .modal dialog is named by aria-labelledby (to an element that exists) or aria-label');
T::eq([], $closes, 'every .btn-close has an accessible name');
T::eq([], $iconOnly, 'no icon-only button or link without aria-label, aria-labelledby or title');
$ai = $sources['ai_settings.php'] ?? '';
T::ok(substr_count($ai, 'role="dialog" aria-modal="true" aria-labelledby=') === 2 && !str_contains($ai, '<span class="close-modal"')
      && str_contains($ai, "e.key !== 'Escape'") && str_contains($ai, 'aiModalOpener.focus()'),
    'AI settings: both provider dialogs are named modal dialogs with a close button, Escape, and focus return');
$asw = $sources['inc/ai_scan_widget.php'] ?? '';
T::ok(str_contains($asw, 'role="dialog" aria-modal="true" aria-labelledby="aiScanModal-title"') && str_contains($asw, '<button type="button" id="aiScanCloseBtn"')
      && str_contains($asw, "getElementById('aiScanCloseBtn').addEventListener('click', function () { closeAIScanModal(); })")
      && str_contains($asw, 'aiScanOpener.focus()'), 'AI scan widget: a named modal dialog with a real close button and focus return');

// ---------------------------------------------------------------------------------------------------
T::group('Tables');
$noScope = [];
$emptyTh = [];
foreach ($markups as $f => $s) {
    foreach (a11y_tags($s, 'th') as [$tag, $attrs, $line]) {
        if (!preg_match('/\bscope="(col|row|colgroup|rowgroup)"/', $attrs)) {
            $noScope[] = "{$f}:{$line}";
        }
    }
    if (preg_match_all('/<th\b[^>]*>\s*<\/th>/', $s, $em, PREG_OFFSET_CAPTURE)) {
        foreach ($em[0] as [$x, $off]) { $emptyTh[] = $f . ':' . (substr_count(substr($s, 0, $off), "\n") + 1); }
    }
}
T::eq([], $noScope, 'every <th> has scope="col" or scope="row"');
T::eq([], $emptyTh, 'no empty header cell (an action column names itself with visually hidden text)');

// ---------------------------------------------------------------------------------------------------
T::group('ARIA use');
$prohibited = [];
$listitemLinks = [];
$tabindex = [];
$noAlt = [];
$clickOnly = [];
foreach ($markups as $f => $s) {
    foreach (a11y_tags($s, 'span|div|i|b|small|strong|p') as [$tag, $attrs, $line]) {
        if (preg_match('/\saria-label=/', $attrs) && !preg_match('/\srole=/', $attrs)) {
            $prohibited[] = "{$f}:{$line} <{$tag}>";
        }
    }
    foreach (a11y_tags($s, 'a') as [$tag, $attrs, $line]) {
        if (preg_match('/role="listitem"/', $attrs)) { $listitemLinks[] = "{$f}:{$line}"; }
    }
    if (preg_match("/h\\('a', \\{[^}]*role: 'listitem'/", $s)) { $listitemLinks[] = "{$f} (script)"; }
    if (preg_match_all('/tabindex="([1-9]\d*)"/', $s, $tm)) { $tabindex[] = $f; }
    foreach (a11y_tags($s, 'div|span|td|tr|li|i|p|img') as [$tag, $attrs, $line, $off]) {
        // A clickable card that wraps a native control (security_scan.php's scan types) is a mouse convenience: the
        // checkbox inside is the keyboard path.
        if (preg_match('/\sonclick=/', $attrs) && !(preg_match('/role="(button|link)"/', $attrs) && preg_match('/tabindex="0"/', $attrs))
            && !preg_match('/^\s*<input\b/', substr($s, $off + strlen($tag) + strlen($attrs) + 2, 200))) {
            $clickOnly[] = "{$f}:{$line} <{$tag}>";
        }
    }
    foreach (a11y_tags($s, 'img') as [$tag, $attrs, $line]) {
        if (!preg_match('/\balt=/', $attrs)) { $noAlt[] = "{$f}:{$line}"; }
    }
    foreach (a11y_tags($s, 'canvas') as [$tag, $attrs, $line]) {
        if (!preg_match('/role="img"/', $attrs) || !preg_match('/aria-label(ledby)?=/', $attrs)) { $noAlt[] = "{$f}:{$line} <canvas>"; }
    }
}
T::eq([], $prohibited, 'aria-label is never put on a generic element without a role (axe aria-prohibited-attr)');
T::eq([], $listitemLinks, 'no link carries role="listitem" (axe aria-allowed-role)');
T::eq([], $tabindex, 'no positive tabindex');
T::eq([], $clickOnly, 'no click handler on an element the keyboard cannot reach (a button, or role plus tabindex="0")');
T::eq([], $noAlt, 'every <img> has an alt attribute and every chart <canvas> is a named image');

// ---------------------------------------------------------------------------------------------------
T::group('Landmarks, live regions, shell');
$hdr = $sources['inc/header.php'] ?? '';
T::ok(str_contains($hdr, 'role="search" aria-label="Fleet"') && !str_contains($hdr, 'role="listbox"')
      && str_contains($hdr, 'id="globalSearchStatus" class="visually-hidden" role="status" aria-live="polite"'),
    'global search: a named search landmark, no listbox without options, results announced in a polite live region');
T::ok(!preg_match('/class="user-menu-button"[^>]*aria-label=/', $hdr) && str_contains($hdr, '<span class="visually-hidden">Account menu for '),
    'account menu button: its name contains the visible user name (axe label-content-name-mismatch)');
T::ok(str_contains($hdr, 'status-dot-\' + tone + \'" aria-hidden="true"></span><span class="visually-hidden">'), 'search results: firewall status is text, not an aria-label on a span');
foreach (['login.php', 'verify2fa.php'] as $p) {
    $s = $sources[$p] ?? '';
    T::ok(substr_count($s, '<main class="login-wrapper">') === 1 && substr_count($s, '</main>') === 1 && str_contains($s, 'role="alert"'),
        "{$p}: one main landmark, errors announced as alerts");
}
$live = [
    'firewall_proxy_ondemand.php' => 'id="statusText" class="fw-medium" role="status"',
    'dev_features.php' => 'id="updateStatus" class="alert" role="status"',
    'firewall_connect.php' => 'id="progressError" class="alert alert-danger mt-3" role="alert"',
    'security_scan.php' => 'id="progress-message" class="text-center mb-3 text-ink" role="status"',
    'inc/ai_scan_widget.php' => 'id="scanStatus" class="mt-3 text-success" role="status"',
    'firewall_details.php' => 'id="scanStatus" class="alert alert-info mt-3" role="status"',
    'diagnostics.php' => 'role="log" aria-label="Test results"',
    'vpn_diagnostics.php' => 'id="p-msg" class="small mb-2" role="status"',
    'system_update.php' => 'id="update-result" role="status"',
    'network_tools.php' => 'role="log" aria-label="Tool output"',
];
foreach ($live as $p => $needle) {
    T::ok(str_contains($sources[$p] ?? '', $needle), "{$p}: asynchronous status is a live region");
}
T::ok(str_contains($sources['firewall_details.php'] ?? '', "toast.setAttribute('role', type === 'danger' ? 'alert' : 'status')"), 'firewall details: toasts are announced');
foreach (['nginx_logs.php' => 'id="logViewerContainer" tabindex="0" role="region"', 'package_builder.php' => 'class="exclude-list" tabindex="0" role="region"'] as $p => $needle) {
    T::ok(str_contains($sources[$p] ?? '', $needle), "{$p}: the scrolling region can be reached with the keyboard");
}

// ---------------------------------------------------------------------------------------------------
T::group('Second pass (pages and controls added 3.123 - 3.148)');
// axe color-contrast: Bootstrap's text-dark (#212529, !important) on a status badge overrode the badge's own text token
// and was unreadable on the dark theme's warning ground (incidents, config drift, health, fleet updates).
$textDark = [];
foreach ($sources as $f => $s) {
    if (preg_match_all("/'(?:warning|info|light|secondary|success|danger|primary) text-dark'/", $s, $m)) { $textDark[] = $f; }
    if (preg_match('/status-badge[^"\']*\btext-dark\b/', $s)) { $textDark[] = $f; }
}
T::eq([], array_values(array_unique($textDark)), 'no status badge forces text-dark over its tone (dark theme contrast)');
// axe meta-refresh (WCAG 2.2.1) and WCAG 2.2.2: no page reloads itself on a timer that cannot be paused.
$metaRefresh = [];
$timedReload = [];
foreach ($sources as $f => $s) {
    if (preg_match('/<meta[^>]+http-equiv=["\']refresh/i', $s)) { $metaRefresh[] = $f; }
    // A reload a few seconds after the user's own action is feedback; a repeating or long timer needs opnmgrAutoReload.
    if (preg_match_all('/(?:setTimeout|setInterval|opnmgrEvery)\((?:(?!setTimeout|setInterval|opnmgrEvery).){0,200}?location\.reload\(\)[^,]{0,40},\s*(\d+)\s*\)/s', $s, $m)) {
        foreach ($m[1] as $ms) { if ((int)$ms >= 5000) { $timedReload[] = "{$f} ({$ms} ms)"; } }
    }
}
T::eq([], $metaRefresh, 'no <meta http-equiv="refresh">');
T::eq([], $timedReload, 'no page reloads itself every few seconds except through opnmgrAutoReload (pausable, keeps focus)');
$rf = (string)file_get_contents("{$R}/assets/js/refresh.js");
T::ok(str_contains($rf, 'window.opnmgrAutoReload = function') && str_contains($rf, "btn.setAttribute('aria-pressed'") && str_contains($rf, "'Pause updates'")
      && str_contains($rf, 'FOCUS_KEY') && str_contains($rf, 'document.getElementById(s.id)'),
    'opnmgrAutoReload: a Pause updates toggle button, and focus returns to the element that had it after the reload');
foreach (['policy_deploy.php', 'security_center.php', 'security_emergency.php', 'firewalls.php', 'firewall_details.php', 'monitor.php'] as $p) {
    T::ok(str_contains($sources[$p] ?? '', 'opnmgrAutoReload('), "{$p}: its timed refresh is opnmgrAutoReload");
}
T::ok(substr_count($sources['inc/firewall_overview.php'] ?? '', 'data-fd-autorefresh="15" data-autoreload-note') === 2, 'firewall page: the pause control sits in the push progress callout');
$mon = $sources['monitor.php'] ?? '';
T::ok(str_contains($mon, '<main class="container">') && !str_contains($mon, '<h3>') && substr_count($mon, '<h2 class=\"h3\">') === 2 && str_contains($mon, '<h2 class="h3">'),
    'monitor.php: a main landmark, and its sections are h2 (styled as before) under the h1');
T::ok(substr_count($sources['add_firewall_page.php'] ?? '', '<pre class="p-2 border rounded" tabindex="0" role="region" aria-label="') === 4,
    'add_firewall_page.php: the install guide commands scroll and can be reached with the keyboard (axe scrollable-region-focusable)');
foreach (['id="active_model_hint" class="text-muted text-sm w-100" role="status"', 'id="model_hint" class="text-muted" role="status"'] as $needle) {
    T::ok(str_contains($sources['ai_settings.php'] ?? '', $needle), 'ai_settings.php: the model list result is announced (' . explode('"', $needle)[1] . ')');
}
$wj = $sources['assets/js/dashboard/widgets.js'] ?? '';
$cj = $sources['assets/js/dashboard/core.js'] ?? '';
T::ok(str_contains($wj, 'function swap(ctx, node) {') && str_contains($wj, "'data-att-key': r.key") && str_contains($wj, 'same.focus({ preventScroll: true })'),
    'dashboard: a redrawn widget keeps keyboard focus on the same control (or its heading), e.g. the Needs attention toggles');
T::ok(substr_count($cj, 'refreshAll().then(function () { keepFocus(dw); });') === 2 && str_contains($cj, "dw.querySelector('.dw-head')"),
    'dashboard: after Acknowledge or Dismiss removes the row, focus goes to the widget heading, not the top of the page');
$fdc = (string)file_get_contents("{$R}/assets/css/pages/firewall_details.css");
T::ok(str_contains($fdc, '.fd-callout > a:not([class]) { text-decoration: underline;'), 'firewall page: links in callouts are underlined (axe link-in-text-block)');

// The reproducible run (scripts/axe_demo.sh) and the scan's own fixes.
$uc = (string)file_get_contents("{$R}/scripts/ui_check.js");
$sh = is_file("{$R}/scripts/axe_demo.sh") ? (string)file_get_contents("{$R}/scripts/axe_demo.sh") : '';
T::ok(str_contains($sh, 'opnsense_fw_test*_demo) ;;') && str_contains($sh, 'tests/lib/make_test_db.sh') && str_contains($sh, 'OPNMGR_DEMO=1')
      && str_contains($sh, 'scripts/axe_demo_prepare.php') && str_contains($sh, 'UI_AXE=1') && !str_contains($sh, '__login'),
    'scripts/axe_demo.sh: builds a throwaway *_demo test database, seeds it, signs in through the real form and runs axe');
$prep = is_file("{$R}/scripts/axe_demo_prepare.php") ? (string)file_get_contents("{$R}/scripts/axe_demo_prepare.php") : '';
T::ok(str_contains($prep, "preg_match('/^opnsense_fw_test\\w*_demo$/', \$name)") && str_contains($prep, "query('SELECT DATABASE()')") && str_contains($prep, 'opnmgr_block_direct_web_access'),
    'scripts/axe_demo_prepare.php: refuses any database but a *_demo test database, and checks the connection really targets it');
T::ok(str_contains($uc, "if (page.url().split('#')[0] === BASE + p.split('#')[0]) { await page.goto('about:blank'); }"),
    'ui_check: a #fragment page is loaded afresh, so its dark-theme scan really is dark');
T::ok(str_contains($uc, "console.error('sign-in failed: '") && str_contains($uc, 'UI_EXTRA_PAGES'), 'ui_check: stops when sign-in fails; data-dependent pages can be added');
foreach (['/firewall_acme.php?firewall_id=4', '/rules_edit.php?id=4&op=add', '/vpn_clients.php?firewall_id=4', '/sso_settings.php', '/monitor.php', '/policy_deploy.php?id=2'] as $pg) {
    T::ok(str_contains($uc, "'" . $pg), "ui_check scans {$pg}");
}
$dfs = (string)file_get_contents("{$R}/scripts/demo_fixture_security.php");
T::ok(str_contains($dfs, 'security_feed_sync_builtins();') && str_contains($dfs, '$publish($enh);'), 'demo fixture: profiles are really published (a failure stops the fixture)');

// ---------------------------------------------------------------------------------------------------
T::group('Tag colours (tag_text_class)');
function a11y_ratio(string $a, string $b): float
{
    $lum = function (string $h): float {
        $h = ltrim($h, '#');
        $l = 0.0;
        foreach ([[0, 0.2126], [2, 0.7152], [4, 0.0722]] as [$o, $w]) {
            $c = hexdec(substr($h, $o, 2)) / 255;
            $l += $w * ($c <= 0.03928 ? $c / 12.92 : (($c + 0.055) / 1.055) ** 2.4);
        }
        return $l;
    };
    [$x, $y] = [$lum($a), $lum($b)];
    return (max($x, $y) + 0.05) / (min($x, $y) + 0.05);
}
T::eq('text-black', tag_text_class('#EF4444'), 'a mid red gets black text (white was 3.76:1)');
T::eq('text-white', tag_text_class('#000000'), 'black gets white text');
T::eq('text-black', tag_text_class('#fff'), 'three-digit white gets black text');
T::eq('text-black', tag_text_class('not a colour'), 'an unparseable colour falls back to black');
$worst = 99.0;
for ($r = 0; $r < 256; $r += 17) {
    for ($g = 0; $g < 256; $g += 17) {
        for ($b = 0; $b < 256; $b += 17) {
            $hex = sprintf('#%02X%02X%02X', $r, $g, $b);
            $worst = min($worst, a11y_ratio($hex, tag_text_class($hex) === 'text-white' ? '#FFFFFF' : '#000000'));
        }
    }
}
T::ok($worst >= 4.5, sprintf('over 4,096 colours the chosen text is never under 4.5:1 (worst %.2f)', $worst));
foreach (['firewalls.php', 'firewall_view.php', 'manage_tags_ui.php'] as $p) {
    T::ok(str_contains($sources[$p] ?? '', 'tag_text_class(') && !str_contains($sources[$p] ?? '', 'brightness'), "{$p}: tag badges use tag_text_class");
}

// ---------------------------------------------------------------------------------------------------
T::group('The axe-core run');
$pkg = json_decode((string)file_get_contents("{$R}/package.json"), true);
T::ok(isset($pkg['devDependencies']['axe-core']) && preg_match('/^\d+\.\d+\.\d+$/', $pkg['devDependencies']['axe-core']) && empty($pkg['dependencies']),
    'axe-core is an exactly pinned development dependency (no runtime npm dependency)');
$lock = json_decode((string)file_get_contents("{$R}/package-lock.json"), true);
T::eq($pkg['devDependencies']['axe-core'] ?? null, $lock['packages']['node_modules/axe-core']['version'] ?? null, 'package-lock.json pins the same axe-core');
$uc = (string)file_get_contents("{$R}/scripts/ui_check.js");
T::ok(str_contains($uc, "require.resolve('axe-core/axe.min.js')") && str_contains($uc, "process.env.UI_AXE === '1'") && str_contains($uc, 'const AXE_EXCEPTIONS = ['),
    'scripts/ui_check.js runs axe-core on request (UI_AXE=1) with a documented exception list');
T::ok(!preg_match('/disableRules|rules:\s*\{|runOnly/', $uc), 'no axe rule is disabled or narrowed globally');
preg_match('/const AXE_EXCEPTIONS = \[(.*?)\];/s', $uc, $ex);
preg_match_all("/rule: '([a-z-]+)', page: '([^']+)', target: '([^']+)', why: '[^']{20,}'/", $ex[1] ?? '', $exm, PREG_SET_ORDER);
$doc = is_file("{$R}/docs/ACCESSIBILITY.md") ? (string)file_get_contents("{$R}/docs/ACCESSIBILITY.md") : '';
T::ok(substr_count($ex[1] ?? '', 'rule:') === count($exm), 'every axe exception names a rule, a page, a target and a reason');
$undoc = array_values(array_filter($exm, fn($e) => !str_contains($doc, '`' . $e[1] . '`') || !str_contains($doc, $e[2])));
T::eq([], array_map(fn($e) => $e[1] . ' ' . $e[2], $undoc), 'every axe exception is listed in docs/ACCESSIBILITY.md');
T::ok(str_contains($doc, 'No screen reader') && str_contains($doc, 'UI_AXE=1'), 'docs/ACCESSIBILITY.md says how to run axe and that no screen-reader session was run');
foreach (array_keys($deferred) as $d) {
    T::ok(file_exists("{$R}/" . rtrim($d, '/')) && str_contains($doc, $d), "deferred {$d} exists and is listed in docs/ACCESSIBILITY.md");
}

exit(T::summary());
