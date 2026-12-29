<?php
/**
 * MSPZero design system in OPNManager (3.91.0).
 *
 *  - tokens.css is generated from docs/ux/design-tokens.json and current;
 *  - every contrast pair of the shared specification meets its minimum (computed, WCAG 2.x);
 *  - the design-system and sign-in stylesheets use tokens only (no hex), no text under 12px, no z-index above 1100;
 *  - no page or script loads anything from a CDN or font host; the CSP allows only this installation;
 *  - drift ceilings (hex colours, inline styles, <style> blocks, confirm(), small fonts) never rise;
 *  - the navigation keeps every destination with its permission check, and its links exist;
 *  - the shell renders with a skip link, a named navigation landmark, aria-current and role-filtered entries;
 *  - sign-in and two-factor pages use the shared, self-hosted assets.
 *
 * Run with: tests/lib/make_test_db.sh && DB_NAME=opnsense_fw_test php tests/design_system_test.php
 */

require_once __DIR__ . '/bootstrap.php';
require_once TEST_ROOT . '/inc/bootstrap_agent.php';
require_once TEST_ROOT . '/scripts/build_design_tokens.php';
require_once TEST_ROOT . '/inc/navigation_model.php';
require_once TEST_ROOT . '/inc/permissions.php';

$R = TEST_ROOT;

// ---------------------------------------------------------------------------------------------------
T::group('Tokens');
T::ok(file_get_contents("{$R}/assets/css/tokens.css") === dt_build(), 'assets/css/tokens.css is generated from docs/ux/design-tokens.json and current');
$d = dt_load();
T::eq('--cs-', $d['meta']['cssPrefix'] ?? '', 'shared prefix --cs-');
$lightKeys = array_keys(dt_flatten($d, $d['theme']['light']));
$darkKeys = array_keys(dt_flatten($d, $d['theme']['dark']));
sort($lightKeys); sort($darkKeys);
T::ok($lightKeys === $darkKeys, 'light and dark define the same tokens');

function ds_rgb(string $hex): array
{
    $h = ltrim($hex, '#');
    return [hexdec(substr($h, 0, 2)), hexdec(substr($h, 2, 2)), hexdec(substr($h, 4, 2))];
}
function ds_lum(array $c): float
{
    $f = array_map(function ($x) { $x /= 255; return $x <= 0.03928 ? $x / 12.92 : (($x + 0.055) / 1.055) ** 2.4; }, $c);
    return 0.2126 * $f[0] + 0.7152 * $f[1] + 0.0722 * $f[2];
}
function ds_ratio(string $a, string $b): float
{
    $l1 = ds_lum(ds_rgb($a));
    $l2 = ds_lum(ds_rgb($b));
    return (max($l1, $l2) + 0.05) / (min($l1, $l2) + 0.05);
}
$fails = [];
$pairs = $d['contrast-pairs']['pairs'];
foreach ($pairs as $p) {
    $vars = dt_theme_vars($d, $p['theme']);
    $fg = $vars['color-' . str_replace('.', '-', $p['fg'])] ?? null;
    $bg = $vars['color-' . str_replace('.', '-', $p['bg'])] ?? null;
    if ($fg === null || $bg === null || strlen(ltrim($fg, '#')) < 6 || strlen(ltrim($bg, '#')) < 6) {
        $fails[] = "{$p['theme']} {$p['fg']} on {$p['bg']}: token missing";
        continue;
    }
    $r = ds_ratio($fg, $bg);
    if ($r + 0.005 < (float)$p['min']) {
        $fails[] = sprintf('%s %s on %s: %.2f < %.1f', $p['theme'], $p['fg'], $p['bg'], $r, $p['min']);
    }
}
T::ok(count($pairs) >= 200 && !$fails, count($pairs) . ' contrast pairs meet their minimum' . ($fails ? ': ' . implode('; ', array_slice($fails, 0, 5)) : ''));
$light = dt_theme_vars($d, 'light');
$dark = dt_theme_vars($d, 'dark');
foreach (['bg-page' => ['#F4F7FB', '#0B1220'], 'bg-surface' => ['#FFFFFF', '#152033'], 'text-primary' => ['#172033', '#E2E8F0'],
          'text-muted' => ['#5B6576', '#94A3B8'], 'border-subtle' => ['#DCE3EC', '#24395A'], 'nav-bg' => ['#14243A', '#14243A']] as $k => [$l, $dk]) {
    T::ok(strcasecmp($light["color-{$k}"], $l) === 0 && strcasecmp($dark["color-{$k}"], $dk) === 0, "palette: {$k} {$l} / {$dk}");
}

// ---------------------------------------------------------------------------------------------------
T::group('Stylesheets');
// ui.page_sweep: page stylesheets under assets/css/pages/ follow the same rules as the design system.
foreach (array_merge(['assets/css/design-system.css', 'assets/css/auth.css'], array_map(fn($f) => substr($f, strlen($R) + 1), glob("{$R}/assets/css/pages/*.css") ?: [])) as $css) {
    $s = (string)preg_replace('~/\*.*?\*/~s', '', (string)file_get_contents("{$R}/{$css}"));
    T::ok(!preg_match('/#[0-9a-fA-F]{3,8}\b/', $s), "{$css}: colours only from tokens (no hex)");
    preg_match_all('/font-size:\s*(\d+(?:\.\d+)?)px/', $s, $m);
    T::ok(!array_filter($m[1], fn($v) => (float)$v < 12), "{$css}: no text under 12px");
    preg_match_all('/z-index:\s*(\d+)/', $s, $z);
    T::ok(!array_filter($z[1], fn($v) => (int)$v > 1100), "{$css}: no z-index above 1100");
}
$ds = (string)file_get_contents("{$R}/assets/css/design-system.css");
// The shell's classes must not collide with Bootstrap's: styling .nav-item (Bootstrap's tab item) as a full-width
// sidebar row stacked every tab bar vertically (found in the 3.91.0 screenshots, firewall details).
T::ok(!preg_match('/\.nav-item\b(?!s)/', $ds) && !preg_match('/\.nav-link\b/', preg_replace('/\.nav-(tabs|pills) \.nav-link|\.nav-link(:focus-visible| \{)/', '', $ds)),
    'the shell does not restyle Bootstrap .nav-item (tabs keep their layout)');
T::ok(str_contains($ds, 'prefers-reduced-motion: reduce') && str_contains($ds, ':focus-visible') && str_contains($ds, '.skip-link'), 'reduced motion, visible focus and the skip link are defined');
T::ok(str_contains($ds, 'url("../vendor/inter-4.1/InterVariable.woff2")') && is_file("{$R}/assets/vendor/inter-4.1/InterVariable.woff2") && is_file("{$R}/assets/vendor/inter-4.1/LICENSE.txt"),
    'Inter is self-hosted with its licence');
foreach (['bootstrap-5.3.8/css/bootstrap.min.css', 'bootstrap-5.3.8/js/bootstrap.bundle.min.js', 'fontawesome-6.7.2/css/all.min.css',
          'fontawesome-6.7.2/webfonts/fa-solid-900.woff2', 'chartjs-4.5.1/chart.umd.min.js', 'leaflet-1.9.4/leaflet.js'] as $f) {
    T::ok(is_file("{$R}/assets/vendor/{$f}"), "vendored: {$f}");
}

// ---------------------------------------------------------------------------------------------------
T::group('No CDN, strict CSP');
exec('cd ' . escapeshellarg($R) . ' && git ls-files --cached --others --exclude-standard "*.php" "*.js" "*.css" 2>/dev/null', $all);
$cdn = [];
foreach ($all as $f) {
    if (preg_match('#^(lib|tests|vendor|node_modules|assets/vendor|scripts|plugin|agent)/#', $f) || !is_file("{$R}/{$f}")) {
        continue;
    }
    $s = (string)file_get_contents("{$R}/{$f}");
    if (preg_match('#https://(cdn\.jsdelivr\.net|cdnjs\.cloudflare\.com|unpkg\.com|fonts\.googleapis\.com|fonts\.gstatic\.com|code\.jquery\.com)#', $s)) {
        $cdn[] = $f;
    }
}
T::ok(!$cdn, 'no page, script or stylesheet loads from a CDN or font host' . ($cdn ? ': ' . implode(', ', $cdn) : ''));
$hdr = (string)file_get_contents("{$R}/inc/header.php");
// 3.103.0: the policy is one literal; its only variable part, {TILES}, is the dashboard map's tile origin, validated in
// inc/dashboard/map_tiles.php (https host or nothing).
// 3.103.2: the same tile origin for the OpenStreetMap block check (connect-src), or nothing. Since the deferred review
// items the policies are built by csp_policies() (inc/csp.php): strict (nonce) or legacy plus report-only.
require_once "{$R}/inc/csp.php";
$cspOk = true;
foreach ([false, true] as $legacy) {
    foreach (csp_policies($legacy, '{TILES}', '{CONNECT}') as $csp) {
        if ($csp === null) { continue; }
        $cspOk = $cspOk && !preg_match('/jsdelivr|cdnjs|googleapis|gstatic|picsum|\*\./', $csp) && str_contains($csp, "font-src 'self'")
            && substr_count($csp, '{TILES}') === 1 && substr_count($csp, '{CONNECT}') === 1;
    }
}
T::ok($cspOk && str_contains($hdr, 'csp_policies(csp_page_is_legacy(), $opnmgr_tile_src, $opnmgr_tile_connect)')
      && str_contains($hdr, "header('Content-Security-Policy: ' . \$opnmgr_csp_enforced)")
      && str_contains($hdr, 'dashboard_map_tile_csp_source()') && str_contains($hdr, 'dashboard_map_tile_connect_source()'),
    'CSP allows only this installation (plus the configured map tile host, never a wildcard by default)');

// ---------------------------------------------------------------------------------------------------
T::group('Drift ceilings');
$ceil = json_decode((string)file_get_contents("{$R}/scripts/design-drift.json"), true)['ceilings'];
exec('cd ' . escapeshellarg($R) . ' && git ls-files --cached --others --exclude-standard "*.php"', $php);
$cnt = ['hex_literals_php' => 0, 'inline_style_attributes' => 0, 'style_blocks' => 0, 'window_confirm' => 0, 'small_font_sizes' => 0];
foreach ($php as $f) {
    if (preg_match('#^(lib|tests|vendor|scripts|cron|database|agent|plugin)/#', $f) || !is_file("{$R}/{$f}")) {
        continue;
    }
    $s = (string)file_get_contents("{$R}/{$f}");
    $cnt['hex_literals_php'] += preg_match_all('/#[0-9a-fA-F]{6}\b|#[0-9a-fA-F]{3}\b/', $s);
    $cnt['inline_style_attributes'] += preg_match_all('/style="/', $s);
    $cnt['style_blocks'] += preg_match_all('/<style/', $s);
    $cnt['window_confirm'] += preg_match_all('/\bconfirm\(/', $s);
    $cnt['small_font_sizes'] += preg_match_all('/font-size:\s*(0\.[0-6][0-9]?rem|0\.7rem|9px|10px|11px)/', $s);
}
$cnt['hex_literals_app_css'] = preg_match_all('/#[0-9a-fA-F]{3,8}\b/', (string)file_get_contents("{$R}/assets/css/app.css"));
// ui.page_sweep: scripts read colours from the tokens (window.opnmgrToken / getComputedStyle), never hex.
exec('cd ' . escapeshellarg($R) . ' && git ls-files --cached --others --exclude-standard "assets/js/*.js"', $jsFiles);
$cnt['hex_literals_js'] = 0;
foreach ($jsFiles as $f) {
    if (is_file("{$R}/{$f}")) { $cnt['hex_literals_js'] += preg_match_all('/#[0-9a-fA-F]{6}\b|#[0-9a-fA-F]{3}\b/', (string)file_get_contents("{$R}/{$f}")); }
}
foreach ($cnt as $k => $v) {
    T::ok($v <= (int)$ceil[$k], "{$k}: {$v} (ceiling {$ceil[$k]})");
}

// ---------------------------------------------------------------------------------------------------
T::group('Page headers (ui.page_sweep)');
// Every root-level page that draws the shell opens with the standard page header (docs/ux/DESIGN_SYSTEM.md): a
// .page-header with exactly one <h1>, actions in .page-actions, a short .page-description. Counted in source.
$headerAllow = [
    // The dashboard draws its own widget-grid head (.dash-head) with the page's one <h1>; checked below instead.
    'dashboard.php' => 'own .dash-head',
    // Three mutually exclusive views (weights, one firewall, the fleet list); each branch renders one header and one <h1>.
    'security_exposure.php' => 'branch-exclusive views',
];
$shellPages = 0;
$headerMissing = [];
foreach (glob("{$R}/*.php") as $pf) {
    $src = (string)file_get_contents($pf);
    if (!preg_match("~(require|include)(_once)?\\s*\\(?\\s*(__DIR__\\s*\\.\\s*)?'/?inc/header\\.php'~", $src)) {
        continue;
    }
    $shellPages++;
    $name = basename($pf);
    $h1 = preg_match_all('/<h1\b/', $src);
    $ph = preg_match_all('/class="page-header[" ]/', $src);
    if ($name === 'dashboard.php') {
        if (!str_contains($src, 'class="dash-head') || $h1 !== 1) { $headerMissing[] = $name; }
        continue;
    }
    if ($name === 'security_exposure.php') {
        if ($ph < 1 || $ph !== $h1) { $headerMissing[] = $name; }
        continue;
    }
    if (isset($headerAllow[$name])) {
        continue;
    }
    if ($ph !== 1 || $h1 !== 1) { $headerMissing[] = "{$name} (page-header {$ph}, h1 {$h1})"; }
}
T::ok($shellPages >= 80, "{$shellPages} root-level pages draw the shell");
T::eq([], $headerMissing, 'every shell page has one .page-header and exactly one <h1> (allowlist: ' . implode(', ', array_keys($headerAllow)) . ')');
foreach ($headerAllow as $name => $why) {
    T::ok(is_file("{$R}/{$name}"), "allowlisted page exists: {$name} ({$why})");
}
$subnav = (string)file_get_contents("{$R}/inc/security_subnav.php");
$secPages = ['security_center.php', 'security_profiles.php', 'security_profile.php', 'security_emergency.php', 'security_exceptions.php', 'security_installation.php', 'security_tools.php',
    'security_reputation.php', 'security_geo.php', 'security_feeds.php', 'security_scan.php', 'security_lookup.php', 'security_dns.php', 'security_exposure.php'];
$noSub = array_values(array_filter($secPages, fn($p) => !str_contains((string)file_get_contents("{$R}/{$p}"), "/inc/security_subnav.php'")));
T::eq([], $noSub, 'every Security Center page shows the shared sub-navigation');
T::ok(str_contains($subnav, "can('security.view')") && str_contains($subnav, 'aria-current="page"') && str_contains($subnav, 'aria-label="Security Center"'),
    'the sub-navigation is gated by security.view, named, and marks the current tab');

// ---------------------------------------------------------------------------------------------------
T::group('Navigation model');
$model = opnmgr_nav_model();
$items = array_merge(...array_map(fn($g) => $g['items'], $model));
$hrefs = array_map(fn($i) => parse_url($i['href'], PHP_URL_PATH), $items);
foreach ($hrefs as $h) {
    T::ok(is_file($R . $h), "nav target exists: {$h}");
}
// Every destination the 3.90 sidebar offered, with its gate.
$before = ['/search.php' => null, '/dashboard.php' => null, '/firewalls.php' => null, '/customers.php' => null, '/manage_tags_ui.php' => null,
    '/add_firewall_page.php' => null, '/incidents.php' => 'alert.view', '/maintenance.php' => 'maintenance.manage', '/alerts.php' => null,
    '/network_tools.php' => null, '/security_scan.php' => null, '/security_center.php' => 'security.view', '/security_reputation.php' => 'security.view',
    '/security_geo.php' => 'security.view', '/security_feeds.php' => 'security.view', '/security_lookup.php' => 'security.view',
    '/fleet_updates.php' => 'firewall.view', '/customer_checks.php' => 'customer.view', '/bulk_operations.php' => 'bulk.operate',
    '/config_search.php' => 'config.search', '/firewall_health.php' => 'health.view', '/config_drift.php' => 'drift.view',
    '/policy_templates.php' => 'template.view', '/vpn_topology.php' => 'vpn.view',
    '/customer_reports.php' => 'report.view', '/integrations.php' => 'integration.view', '/connected_applications.php' => 'connect.view',
    '/audit_log.php' => 'audit.view', '/doc_viewer.php' => null, '/users.php' => 'user.manage', '/settings.php' => 'settings.manage',
    '/settings_tasks.php' => 'settings.manage', '/logs.php' => 'settings.manage', '/admin_queue.php' => 'command.view', '/about.php' => null];
$byHref = [];
foreach ($items as $i) {
    $byHref[parse_url($i['href'], PHP_URL_PATH)] = $i['cap'];
    // 3.101.3: a hub item (More security tools) declares the pages it leads to, each with its own gate.
    foreach ($i['also'] ?? [] as $ah => $acap) { $byHref[$ah] = $acap; }
}
foreach ($before as $h => $cap) {
    T::ok(array_key_exists($h, $byHref) && $byHref[$h] === $cap, "kept: {$h} (" . ($cap ?? 'all signed-in users') . ')');
}
$matrix = opnmgr_permission_matrix();
foreach ($items as $i) {
    if ($i['cap'] !== null && !isset($matrix[$i['cap']])) {
        T::ok(false, "unknown capability {$i['cap']}");
    }
}
T::ok(count($model) === 6 && $model[4]['label'] === 'Security Center', 'groups: Overview, Fleet, Operations, Network, Security Center, Administration');

// ---------------------------------------------------------------------------------------------------
T::group('Shell rendering');
$csrf = str_repeat('a', 64);
$users = [];
foreach (['admin', 'technician', 'readonly'] as $role) {
    db()->prepare('INSERT INTO users (username, password, role, is_active, totp_secret) VALUES (?, "x", ?, 1, "JBSWY3DPEHPK3PXP")')
        ->execute(['__ds_' . $role . bin2hex(random_bytes(3)), $role]);
    $uid = (int)db()->lastInsertId();
    $users[$role] = ['user_id' => $uid, 'username' => 'u' . $uid, 'role' => $role, 'session_version' => 0, 'twofa_verified' => true,
        'login_time' => time(), 'last_activity' => time(), 'last_regenerated' => time(), 'csrf_token' => $csrf];
}
register_shutdown_function(function () use ($users) {
    foreach ($users as $u) { db()->prepare('DELETE FROM users WHERE id = ?')->execute([$u['user_id']]); }
});
$r = call_endpoint('dashboard.php', ['method' => 'GET', 'session' => $users['admin']]);
$b = $r['body'];
T::ok($r['status'] === 200 && !preg_match('/(Warning|Notice|Fatal error|Deprecated):/', $b), 'dashboard renders in the new shell');
T::ok(str_contains($b, '<a class="skip-link" href="#main-content">Skip to content</a>') && str_contains($b, 'id="main-content"'), 'skip link to main content');
T::ok(str_contains($b, '<nav class="app-sidebar" id="sidebar" aria-label="Main">'), 'navigation landmark named Main');
T::ok((bool)preg_match('~href="/dashboard.php" aria-current="page"~', $b), 'current page marked with aria-current');
T::ok(substr_count($b, 'aria-expanded=') >= 6 && str_contains($b, 'aria-controls="nav-group-security"'), 'groups are buttons with aria-expanded / aria-controls');
T::ok(str_contains($b, 'data-theme-choice="system"') && str_contains($b, 'data-density-choice="comfortable"'), 'theme (light / dark / system) and density menus');
T::ok(str_contains($b, '/assets/css/tokens.css') && str_contains($b, '/assets/css/design-system.css') && !str_contains($b, 'cdn.jsdelivr'), 'self-hosted assets, tokens first');
T::ok(str_contains($b, "localStorage.getItem('opnmgr-theme')") && strpos($b, 'opnmgr-theme') < strpos($b, 'bootstrap.min.css'), 'theme applied before the stylesheets (no flash)');
T::ok(str_contains($b, 'Users and permissions') && str_contains($b, 'Design system'), 'administrators see administration entries');
$ro = call_endpoint('dashboard.php', ['method' => 'GET', 'session' => $users['readonly']])['body'];
T::ok(!str_contains($ro, 'Users and permissions') && !str_contains($ro, 'href="/settings.php"') && str_contains($ro, 'Security overview'), 'read-only users see only entries they can open');
$te = call_endpoint('dashboard.php', ['method' => 'GET', 'session' => $users['technician']])['body'];
T::ok(str_contains($te, 'href="/maintenance.php"') && !str_contains($te, 'href="/users.php"'), 'technicians: maintenance yes, users no');
$sc = call_endpoint('ui_showcase.php', ['method' => 'GET', 'session' => $users['admin']]);
T::ok($sc['status'] === 200 && str_contains($sc['body'], 'Design system') && str_contains($sc['body'], 'status-badge tone-pending'), 'component showcase renders for administrators');
$scro = call_endpoint('ui_showcase.php', ['method' => 'GET', 'session' => $users['readonly']]);
T::ok($scro['status'] !== 200 || !str_contains($scro['body'], 'contrast-table'), 'showcase is administrators only');
foreach (['login.php', 'verify2fa.php'] as $p) {
    $r = call_endpoint($p, ['method' => 'GET', 'session' => $p === 'verify2fa.php'
        ? ['pending_2fa_user_id' => $users['admin']['user_id'], 'pending_2fa_started' => time(), 'pending_2fa_ip' => '203.0.113.10', 'csrf_token' => $csrf] : null]);
    T::ok(str_contains($r['body'], '/assets/css/tokens.css') && !str_contains($r['body'], 'cdn.jsdelivr') && !str_contains($r['body'], 'googleapis'), "{$p}: shared self-hosted assets");
}

// ---------------------------------------------------------------------------------------------------
T::group('Fail2Ban page: missing wrapper is reported');
// The page used to test empty($fbin) - a constant path, never empty - so a host without the root-run wrapper showed
// an empty jail list instead of the warning. The warning must follow whether the wrapper can actually be run.
$f2b = call_endpoint('fail2ban.php', ['method' => 'GET', 'session' => $users['admin']]);
$f2bWrapper = '/usr/local/sbin/opnmgr-fail2ban-wrapper';
$f2bUsable = file_exists($f2bWrapper) && is_executable($f2bWrapper);
T::ok($f2b['status'] === 200 && str_contains($f2b['body'], '<h1>Fail2Ban</h1>'), 'the Fail2Ban page renders for administrators');
T::eq(!$f2bUsable, str_contains($f2b['body'], 'fail2ban-client not found on the server'),
    'the "not found" warning is shown only when the wrapper is missing (this host: ' . ($f2bUsable ? 'present' : 'missing') . ')');
T::eq($f2bUsable, str_contains($f2b['body'], 'fa-shield-alt me-1"></i>Jails'), 'the jail list is shown only when the wrapper can be run');
// The same page with the wrapper path pointed somewhere that does not exist, so the missing case runs on every host.
$f2bSrc = (string)file_get_contents(TEST_ROOT . '/fail2ban.php');
$f2bCopy = '.f2b_missing_wrapper_' . getmypid() . '.php';
file_put_contents(TEST_ROOT . '/' . $f2bCopy, str_replace($f2bWrapper, '/nonexistent/opnmgr-fail2ban-wrapper', $f2bSrc));
$f2bMissing = call_endpoint($f2bCopy, ['method' => 'GET', 'session' => $users['admin']]);
@unlink(TEST_ROOT . '/' . $f2bCopy);
T::ok(substr_count($f2bSrc, $f2bWrapper) >= 1 && str_contains($f2bMissing['body'], 'fail2ban-client not found on the server')
    && !str_contains($f2bMissing['body'], 'fa-shield-alt me-1"></i>Jails'), 'without the wrapper the page says so instead of listing no jails');

// ---------------------------------------------------------------------------------------------------
T::group('Confirmation dialog (3.92.0)');
$footer = (string)file_get_contents("{$R}/inc/footer.php");
T::ok(str_contains($footer, '/assets/js/confirm.js') && strpos($footer, 'bootstrap.bundle') < strpos($footer, 'confirm.js'), 'the shared dialog loads on every shell page, after Bootstrap');
$cj = (string)file_get_contents("{$R}/assets/js/confirm.js");
T::ok(str_contains($cj, 'window.opnmgrConfirm') && str_contains($cj, "'[data-role=\"cancel\"]'") && str_contains($cj, 'returnFocus'),
    'opnmgrConfirm exists, starts on Cancel for destructive questions and returns focus');
$declarative = 0;
foreach ($php as $f) {
    if (is_file("{$R}/{$f}") && !preg_match('#^(lib|tests|vendor|scripts)/#', $f)) {
        $declarative += substr_count((string)file_get_contents("{$R}/{$f}"), 'data-confirm="');
    }
}
T::ok($declarative >= 30, "pages confirm declaratively ({$declarative} data-confirm attributes)");
T::eq(0, (int)$ceil['window_confirm'], 'no page calls the browser confirm() (ceiling 0)');

// ---------------------------------------------------------------------------------------------------
T::group('Dashboard (3.92.0)');
db()->exec("INSERT INTO customers (name) VALUES ('__dsA'), ('__dsB')");
$cA = (int)db()->query("SELECT id FROM customers WHERE name = '__dsA'")->fetchColumn();
$cB = (int)db()->query("SELECT id FROM customers WHERE name = '__dsB'")->fetchColumn();
db()->prepare('INSERT INTO firewalls (hostname, ip_address, hardware_id, status, customer_id) VALUES (?, "198.51.100.61", ?, "online", ?), (?, "198.51.100.62", ?, "online", ?)')
    ->execute(['__ds_fw_a__', md5(random_bytes(4)), $cA, '__ds_fw_b__', md5(random_bytes(4)), $cB]);
db()->prepare('INSERT INTO user_customer_scopes (user_id, customer_id) VALUES (?, ?)')->execute([$users['technician']['user_id'], $cA]);
register_shutdown_function(function () use ($cA, $cB, $users) {
    db()->exec("DELETE FROM firewalls WHERE hostname IN ('__ds_fw_a__', '__ds_fw_b__')");
    db()->prepare('DELETE FROM user_customer_scopes WHERE user_id = ?')->execute([$users['technician']['user_id']]);
    db()->exec("DELETE FROM customers WHERE id IN ({$cA}, {$cB})");
});
$adm = call_endpoint('dashboard.php', ['method' => 'GET', 'session' => $users['admin']])['body'];
T::ok(str_contains($adm, '__ds_fw_a__') && str_contains($adm, '__ds_fw_b__'), 'an unscoped administrator sees every firewall');
$tech = call_endpoint('dashboard.php', ['method' => 'GET', 'session' => $users['technician']])['body'];
T::ok(str_contains($tech, '__ds_fw_a__') && !str_contains($tech, '__ds_fw_b__'), "a technician scoped to one customer does not see another customer's firewall (was visible before 3.92.0)");
T::ok(str_contains($adm, 'Needs attention') && str_contains($adm, 'Firewalls online') && str_contains($adm, 'Not measured'), 'attention first, KPIs, and unmeasured data labelled');
// 3.100.2: the dashboard fits one screen on desktop: a shell sized to the window, lists in tabs, panels that scroll inside.
// 3.103.0: the dashboard is a widget grid; the tabbed panel was removed at the maintainer's request.
$core = (string)file_get_contents(TEST_ROOT . '/assets/js/dashboard/core.js');
$mapjs = (string)file_get_contents(TEST_ROOT . '/assets/js/dashboard/map.js');
T::ok(str_contains($adm, 'id="dashGrid"') && str_contains($core, 'var avail = window.innerHeight - top') && str_contains($core, 'S.grid.cellHeight(cell)'),
    'the dashboard grid is sized to the window');
T::ok(str_contains($adm, 'id="dashBoot"') && !str_contains($adm, 'dashTabFleet') && !str_contains($adm, 'dashTabAttention'),
    'attention, firewalls and activity are separate widgets, not tabs');
T::ok(str_contains($mapjs, "'/settings.php#server_location'"), 'the map links to the management server location setting');
T::ok(!preg_match('/#[0-9a-fA-F]{6}\b/', (string)file_get_contents("{$R}/dashboard.php") . (string)file_get_contents("{$R}/assets/css/dashboard.css")), 'the dashboard uses tokens only (charts and map markers included)');


// ---------------------------------------------------------------------------------------------------
T::group('Sites page and the firewall VPN tab (3.93.0)');
db()->exec("INSERT INTO customers (name) VALUES ('__stA'), ('__stB')");
$sA = (int)db()->query("SELECT id FROM customers WHERE name = '__stA'")->fetchColumn();
$sB = (int)db()->query("SELECT id FROM customers WHERE name = '__stB'")->fetchColumn();
db()->prepare('INSERT INTO user_customer_scopes (user_id, customer_id) VALUES (?, ?)')->execute([$users['technician']['user_id'], $sA]);
register_shutdown_function(function () use ($sA, $sB) {
    db()->exec("DELETE FROM firewall_vpn_tunnels WHERE firewall_id IN (SELECT id FROM firewalls WHERE hostname = '__st_fw__')");
    db()->exec("DELETE FROM firewalls WHERE hostname = '__st_fw__'");
    db()->exec("DELETE FROM sites WHERE customer_id IN ({$sA}, {$sB})");
    db()->exec("DELETE FROM user_customer_scopes WHERE customer_id IN ({$sA}, {$sB})");
    db()->exec("DELETE FROM customers WHERE id IN ({$sA}, {$sB})");
});
$sitePost = fn(string $role, array $post) => call_endpoint('sites.php', ['method' => 'POST', 'session' => $users[$role], 'post' => $post + ['csrf' => $csrf]]);
$siteCount = fn(int $cid) => (int)db()->query("SELECT COUNT(*) FROM sites WHERE customer_id = {$cid}")->fetchColumn();

$r = call_endpoint('sites.php', ['method' => 'GET', 'session' => $users['admin']]);
T::ok($r['status'] === 200 && str_contains($r['body'], 'Add site') && str_contains($r['body'], 'app-sidebar'), 'Sites page renders with Add site for an administrator');
$sitePost('admin', ['action' => 'save', 'site_id' => 0, 'customer_id' => $sA, 'name' => 'HQ', 'is_active' => 1]);
$sitePost('admin', ['action' => 'save', 'site_id' => 0, 'customer_id' => $sA, 'name' => 'Branch', 'is_active' => 1,
    'maintenance_window_start' => '02:00', 'maintenance_window_end' => '04:00', 'maintenance_window_days' => ['0', '6']]);
T::eq(2, $siteCount($sA), 'a customer can have several sites (two added)');
$branch = db()->query("SELECT * FROM sites WHERE customer_id = {$sA} AND name = 'Branch'")->fetch(PDO::FETCH_ASSOC);
T::eq('0,6', (string)$branch['maintenance_window_days'], 'maintenance days are saved');
$sitePost('admin', ['action' => 'save', 'site_id' => $branch['id'], 'customer_id' => $sA, 'name' => 'Branch East', 'is_active' => 1]);
T::eq('Branch East', db()->query("SELECT name FROM sites WHERE id = {$branch['id']}")->fetchColumn(), 'a site can be edited');
$r = call_endpoint('sites.php', ['method' => 'GET', 'session' => $users['admin'], 'get' => ['customer' => $sA]]);
T::ok(str_contains($r['body'], 'Branch East') && str_contains($r['body'], 'HQ'), 'the customer filter lists that customer\'s sites');

db()->prepare('INSERT INTO firewalls (hostname, ip_address, hardware_id, status, customer_id, site_id) VALUES ("__st_fw__", "198.51.100.71", ?, "online", ?, ?)')
    ->execute([md5(random_bytes(4)), $sA, $branch['id']]);
$stFw = (int)db()->lastInsertId();
$sitePost('admin', ['action' => 'delete', 'site_id' => $branch['id']]);
T::eq(2, $siteCount($sA), 'a site with a firewall assigned is not deleted');
$hq = (int)db()->query("SELECT id FROM sites WHERE customer_id = {$sA} AND name = 'HQ'")->fetchColumn();
$sitePost('admin', ['action' => 'delete', 'site_id' => $hq]);
T::eq(1, $siteCount($sA), 'an empty site is deleted');

$sitePost('readonly', ['action' => 'save', 'site_id' => 0, 'customer_id' => $sA, 'name' => 'RO']);
T::eq(1, $siteCount($sA), 'a read-only user cannot add a site');
$sitePost('admin', ['action' => 'save', 'site_id' => 0, 'customer_id' => $sA, 'name' => 'NoCsrf', 'csrf' => str_repeat('z', 64)]);
T::eq(1, $siteCount($sA), 'a wrong CSRF token is refused');
$sitePost('technician', ['action' => 'save', 'site_id' => 0, 'customer_id' => $sB, 'name' => 'Outside']);
T::eq(0, $siteCount($sB), 'a scoped technician cannot add a site under another customer');
$sitePost('technician', ['action' => 'save', 'site_id' => 0, 'customer_id' => $sA, 'name' => 'Inside', 'is_active' => 1]);
T::eq(2, $siteCount($sA), 'a scoped technician can add a site under their own customer');
db()->prepare('INSERT INTO sites (customer_id, name) VALUES (?, "__other_site__")')->execute([$sB]);
$bSite = (int)db()->lastInsertId();
$sitePost('technician', ['action' => 'delete', 'site_id' => $bSite]);
T::eq(1, $siteCount($sB), "a scoped technician cannot delete another customer's site");
$t = call_endpoint('sites.php', ['method' => 'GET', 'session' => $users['technician']])['body'];
T::ok(str_contains($t, 'Inside') && !str_contains($t, '__other_site__'), "a scoped technician does not see another customer's sites");
T::ok(str_contains((string)file_get_contents("{$R}/customers.php"), '/sites.php?customer='), 'each customer links to its sites');
T::ok(str_contains((string)file_get_contents("{$R}/inc/navigation_model.php"), "'/sites.php'"), 'Sites is in the navigation');

db()->prepare('INSERT INTO firewall_vpn_tunnels (firewall_id, vpn_type, name, peer, endpoint, status, rx_bytes, tx_bytes) VALUES (?, "wireguard", "__st_wg__", "pk", "203.0.113.9:51820", "up", 2048, 4096)')
    ->execute([$stFw]);
$d = call_endpoint('firewall_details.php', ['method' => 'GET', 'session' => $users['admin'], 'get' => ['id' => $stFw]])['body'];
T::ok(str_contains($d, 'id="vpn-tab"') && str_contains($d, 'id="vpn"'), 'firewall details has a VPN tab');
T::ok(str_contains($d, '__st_wg__') && str_contains($d, '203.0.113.9') && str_contains($d, '2.0 KB / 4.0 KB'), 'the VPN tab lists this firewall\'s tunnel with peer and traffic');
T::ok(str_contains($d, '/vpn_diagnostics.php?firewall=' . $stFw), 'the VPN tab links to diagnostics for this firewall');

T::group('The shared header does not overwrite page variables (3.112.1)');
// inc/header.php runs in the including page's scope. It used to assign $rows, which replaced the data of any page that
// had set $rows before including it (policy_compliance.php failed; settings.php received undecrypted settings).
$hdrCode = (string)preg_replace('~^\s*//.*$~m', '', (string)file_get_contents(TEST_ROOT . '/inc/header.php'));
preg_match_all('/\$(rows|row|data|items|list|result|results|sources|stmt|out|r)\s*=[^=]/', $hdrCode, $m);
T::eq([], array_values(array_unique($m[1])), 'the header assigns none of the common page variable names');

T::group('Firewall details: tab markup (3.118.1)');
$fd = (string)file_get_contents(TEST_ROOT . '/firewall_details.php');
$ulOpen = strpos($fd, 'id="firewallTabs"');
$tcOpen = strpos($fd, 'id="firewallTabsContent"');
$tcEnd = strpos($fd, '<!-- End Tab Content -->');
T::ok($ulOpen !== false && $tcOpen !== false && $tcEnd !== false && $ulOpen < $tcOpen && $tcOpen < $tcEnd, 'the tab list, the tab content and its end marker are present, in order');
T::ok(substr_count(substr($fd, (int)$ulOpen, (int)$tcOpen - (int)$ulOpen), '</ul>') === 1, 'the tab list is closed before the tab content starts (an open <ul> nested every pane inside it)');
preg_match_all('/class="tab-pane[^"]*" id="([a-z]+)"/', $fd, $pm, PREG_OFFSET_CAPTURE);
$outside = [];
foreach ($pm[1] as [$id, $off]) { if ($off < $tcOpen || $off > $tcEnd) { $outside[] = $id; } }
T::eq([], $outside, 'every tab pane is inside #firewallTabsContent (VPN, Security and Alerts used to follow the scripts)');
preg_match_all('/data-bs-target="#([a-z]+)"/', substr($fd, (int)$ulOpen, (int)$tcOpen - (int)$ulOpen), $tm);
T::eq([], array_values(array_diff($tm[1], array_column($pm[1], 0))), 'every tab button targets a pane that exists');

exit(T::summary());
