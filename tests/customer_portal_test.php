<?php
/**
 * Customer logins and tenant isolation (roadmap msp.tenant_logins, docs/CUSTOMER_PORTAL.md).
 *
 *  - every PHP script the web server can run (pages, api/, ajax/, api/v1/, admin/, connect/) is run with a customer
 *    session and must be refused with the central guard's 403, except the portal allow-list; a script that does not
 *    load inc/bootstrap.php must be listed as sessionless and provably never read the session;
 *  - the portal shows only the account's own customer: another customer's firewall or report id answers 404, exactly
 *    like an id that does not exist, and none of its data appears anywhere;
 *  - with customer logins off (no settings row) a customer account cannot sign in and an open customer session ends;
 *  - two-factor is required by default and enforced on the portal; the account page enrols it;
 *  - staff pages and staff sessions are unaffected; the role holds no capability;
 *  - a customer account cannot create an API token, and a token that exists for one is refused;
 *  - administrators create customer accounts on users.php and publish reports to the portal.
 *
 *   tests/lib/make_test_db.sh opnsense_fw_test_tenant && DB_NAME=opnsense_fw_test_tenant php tests/customer_portal_test.php
 */

require_once __DIR__ . '/bootstrap.php';
require_once TEST_ROOT . '/inc/bootstrap.php';
require_once TEST_ROOT . '/inc/public_api.php';
require_once TEST_ROOT . '/inc/reports/jobs.php';

$dbName = (string)db()->query('SELECT DATABASE()')->fetchColumn();
if (!str_starts_with($dbName, 'opnsense_fw_test')) {
    fwrite(STDERR, "refusing to run against {$dbName}\n");
    exit(2);
}

// ---------------------------------------------------------------------------------------------------------------------
// Fixtures: two customers, each with a firewall, an open alert and a published and an unpublished report.
// ---------------------------------------------------------------------------------------------------------------------
$tag = bin2hex(random_bytes(3));
$storage = sys_get_temp_dir() . '/opnmgr_portal_' . $tag;
mkdir($storage, 0750, true);
$settingsBefore = db()->query("SELECT `name`, `value` FROM settings WHERE `name` IN
    ('customer_logins_enabled', 'customer_logins_require_mfa', 'report_storage_path', 'public_api_enabled')")->fetchAll(PDO::FETCH_KEY_PAIR);
$cleanup = ['users' => [], 'customers' => [], 'firewalls' => []];

function cp_setting(string $n, ?string $v): void
{
    if ($v === null) {
        db()->prepare('DELETE FROM settings WHERE `name` = ?')->execute([$n]);
        return;
    }
    db()->prepare('INSERT INTO settings (`name`,`value`) VALUES (?,?) ON DUPLICATE KEY UPDATE `value` = VALUES(`value`)')->execute([$n, $v]);
}

register_shutdown_function(function () use (&$cleanup, $storage, $settingsBefore) {
    foreach (['customer_logins_enabled', 'customer_logins_require_mfa', 'report_storage_path', 'public_api_enabled'] as $n) {
        cp_setting($n, $settingsBefore[$n] ?? null);
    }
    foreach ($cleanup['users'] as $u) {
        db()->prepare('DELETE FROM api_tokens WHERE user_id = ?')->execute([$u]);
        db()->prepare('DELETE FROM users WHERE id = ?')->execute([$u]);
    }
    db()->exec("DELETE FROM users WHERE username LIKE '\\_\\_cp\\_%'");
    foreach ($cleanup['firewalls'] as $f) {
        db()->prepare('DELETE FROM alert_incidents WHERE firewall_id = ?')->execute([$f]);
        db()->prepare('DELETE FROM firewalls WHERE id = ?')->execute([$f]);
    }
    foreach ($cleanup['customers'] as $c) {
        foreach (['report_shares' => 'report_id IN (SELECT id FROM reports WHERE customer_id = ?)', 'reports' => 'customer_id = ?',
                  'report_jobs' => 'customer_id = ?', 'alert_incidents' => 'customer_id = ?', 'sites' => 'customer_id = ?'] as $t => $w) {
            try { db()->prepare("DELETE FROM {$t} WHERE {$w}")->execute([$c]); } catch (Throwable $e) {}
        }
        db()->prepare('DELETE FROM customers WHERE id = ?')->execute([$c]);
    }
    exec('rm -rf ' . escapeshellarg($storage));
});

cp_setting('report_storage_path', $storage);
cp_setting('customer_logins_enabled', '1');
cp_setting('customer_logins_require_mfa', '0');

$T = [];
foreach (['A', 'B'] as $n) {
    db()->prepare('INSERT INTO customers (name, timezone) VALUES (?, "UTC")')->execute(["__cp Customer {$n} {$tag}"]);
    $cid = (int)db()->lastInsertId();
    $cleanup['customers'][] = $cid;
    db()->prepare('INSERT INTO sites (customer_id, name) VALUES (?, ?)')->execute([$cid, "Site{$n}{$tag}"]);
    $site = (int)db()->lastInsertId();
    db()->prepare("INSERT INTO firewalls (hostname, ip_address, wan_ip, hardware_id, status, customer_id, site_id, enrolled_at, last_checkin,
                                          current_version, agent_version, updates_available, available_version, platform_family)
                   VALUES (?, '198.51.100.71', '203.0.113.71', ?, 'online', ?, ?, '2026-01-01', NOW(), '26.7.1', '1.9.9', 1, '26.7.2', 'opnsense')")
        ->execute(["cpfw{$n}{$tag}", bin2hex(random_bytes(8)), $cid, $site]);
    $fw = (int)db()->lastInsertId();
    $cleanup['firewalls'][] = $fw;
    db()->prepare("INSERT INTO alert_incidents (dedupe_key, dedupe_source, alert_type, severity, status, firewall_id, customer_id, title, detail)
                   VALUES (?, ?, 'firewall.offline', 'critical', 'open', ?, ?, ?, 'detail with 192.0.2.99')")
        ->execute(["cp{$n}{$tag}", "cp{$n}{$tag}", $fw, $cid, "AlertTitle{$n}{$tag}"]);
    $reports = [];
    foreach (['2026-03-01', '2026-04-01'] as $from) {
        $q = report_enqueue(['report_type' => 'customer', 'scope_id' => $cid, 'period' => ['preset' => 'custom', 'from' => $from,
            'to' => date('Y-m-d', strtotime($from . ' +1 day'))], 'pdf' => false], ['queued_at' => 1]);
        $run = report_run_job((int)$q['job_id'], time());
        $reports[] = (int)$run['report_id'];
    }
    // The first report is published to the portal; the second is not.
    db()->prepare('UPDATE reports SET portal_published_at = NOW(), title = ? WHERE id = ?')->execute(["PubReport{$n}{$tag}", $reports[0]]);
    db()->prepare('UPDATE reports SET title = ? WHERE id = ?')->execute(["UnpubReport{$n}{$tag}", $reports[1]]);
    $T[$n] = ['cust' => $cid, 'fw' => $fw, 'pub' => $reports[0], 'unpub' => $reports[1], 'name' => "__cp Customer {$n} {$tag}"];
}

/** A users row and a signed-in session for it. */
function cp_user(string $role, ?int $customerId = null, ?string $password = null, ?string $totp = 'enc:v1:test-fixture-enrolled'): array
{
    global $cleanup;
    $name = '__cp_' . $role . bin2hex(random_bytes(3));
    db()->prepare('INSERT INTO users (username, password, role, customer_id, is_active, totp_secret) VALUES (?,?,?,?,1,?)')
        ->execute([$name, password_hash($password ?? bin2hex(random_bytes(8)), PASSWORD_DEFAULT), $role, $customerId, $totp]);
    $id = (int)db()->lastInsertId();
    $cleanup['users'][] = $id;
    return ['id' => $id, 'username' => $name, 'session' => ['user_id' => $id, 'username' => $name, 'role' => $role, 'session_version' => 0,
        'login_time' => time(), 'last_activity' => time(), 'last_regenerated' => time(), 'csrf_token' => 'cptok']];
}

/** Request a script as the real web server would run it (SCRIPT_FILENAME and SCRIPT_NAME both name it). */
function cp_call(string $script, array $session = null, array $opt = []): array
{
    $opt['session'] = $session;
    $opt['method'] = $opt['method'] ?? 'GET';
    $opt['server'] = ($opt['server'] ?? []) + ['SCRIPT_FILENAME' => TEST_ROOT . '/' . $script];
    return call_endpoint($script, $opt);
}

function cp_denied(array $r): bool
{
    return $r['status'] === 403 && (str_contains($r['body'], 'data-customer-portal-denied') || str_contains($r['body'], 'not_available_to_customer_accounts'));
}

$cA = cp_user('customer', $T['A']['cust']);
$cB = cp_user('customer', $T['B']['cust']);
$admin = cp_user('admin');
$ro = cp_user('readonly');

// ---------------------------------------------------------------------------------------------------------------------
T::group('The role holds nothing');
// ---------------------------------------------------------------------------------------------------------------------
$_SESSION = $cA['session'];
auth_sync_session(true);
T::eq('customer', current_role(), 'a customer session is reported as customer, never folded into a staff role');
T::eq([], capabilities_for_role('customer'), 'the permission matrix grants the customer role no capability');
T::ok(!in_array('customer', OPNMGR_ROLES, true), 'customer is not a staff role (sanitize_role cannot assign it)');
T::eq('readonly', sanitize_role('customer'), 'a staff form submitting role=customer gets read-only, not customer');
$denied = array_filter(array_keys(opnmgr_permission_matrix()), fn($c) => can($c));
T::eq([], array_values($denied), 'can() is false for every capability');
T::ok(!isAdmin(), 'isAdmin() is false');
T::eq([$T['A']['cust']], scope_customer_ids(), 'its customer scope is its one customer, not "all"');
T::ok(!scope_can_firewall($T['B']['fw']) && scope_can_firewall($T['A']['fw']), 'scope_can_firewall: own firewall yes, the other customer\'s no');
T::eq([$T['B']['cust']], scope_customer_ids($cB['id']), 'another customer account looked up by id is limited to its customer too');
$_SESSION = [];
scope_cache_forget();

// ---------------------------------------------------------------------------------------------------------------------
T::group('Every web script refuses a customer session, except the portal');
// ---------------------------------------------------------------------------------------------------------------------
exec('cd ' . escapeshellarg(TEST_ROOT) . ' && git ls-files --cached --others --exclude-standard "*.php" 2>/dev/null', $files, $st);
$web = array_values(array_filter($files, fn($f) => !preg_match(
    '~^(inc|scripts|cron|tests|src|plugin|development|database|deploy|vendor|config|packages|lib|agent|node_modules|backups|downloads|\.claude)/~', $f)
    && is_file(TEST_ROOT . '/' . $f)));
T::ok($st === 0 && count($web) > 250, 'web-served PHP scripts were listed (' . count($web) . ')');
foreach (['api/v1/index.php', 'ajax/fail2ban.php', 'admin/reset_agent.php', 'portal/index.php'] as $must) {
    T::ok(in_array($must, $web, true), "{$must} is among them");
}

// Scripts that never load inc/bootstrap.php: they start no session or discard it, so a customer session carries no
// authority there. Each must stay sessionless (checked below); a new one fails until it is reviewed and listed.
$sessionless = [
    'agent_checkin.php' => 'agent API key/HMAC', 'agent_enroll.php' => 'enrolment token', 'api/agent_config.php' => 'agent auth',
    'api/agent_ping_data.php' => 'agent auth', 'api/agent_speedtest_result.php' => 'agent auth', 'api/check_firewall.php' => 'agent auth',
    'api/check_update_flag.php' => 'agent auth', 'api/check_update_request.php' => 'agent auth', 'api/check_updater_commands.php' => 'agent auth',
    'api/clear_update_flag.php' => 'agent auth', 'api/command_result.php' => 'agent auth', 'api/customer_probe.php' => 'probe token',
    'api/download_restore_config.php' => 'agent auth', 'api/firewall_status.php' => 'agent auth', 'api/get_client_ip.php' => 'public, echoes the caller',
    'api/get_commands.php' => 'agent auth', 'api/get_enroll_script.php' => 'enrolment token', 'api/get_enroll_script_http.php' => 'enrolment token',
    'api/get_enrollment_script.php' => 'enrolment token', 'api/integration_inbound.php' => 'integration signature',
    'api/m0nitor_inbound.php' => 'm0nitor HMAC signature',
    'api/policy_artifact.php' => 'agent auth', 'api/queue_updater_command.php' => 'agent auth', 'api/record_latency.php' => 'agent auth',
    'api/report_updater_completion.php' => 'agent auth', 'api/security_rep_list.php' => 'agent auth', 'api/tunnel_connect.php' => 'agent auth',
    'api/update_complete.php' => 'agent auth', 'api/update_status.php' => 'agent auth', 'api/update_tunnel_status.php' => 'agent auth',
    'api/upload_backup.php' => 'agent auth', 'api/upload_diagnostics.php' => 'agent auth',
    'api/v1/index.php' => 'bearer token; discards any session', 'config.php' => 'configuration, no output',
    'connect/index.php' => 'Agit8or Connect peer signature', 'download_agent.php' => 'public agent download', 'index.php' => 'redirect to sign-in',
    'enroll_firewall.php' => 'retired enrolment callback', 'enroll_firewall_new.php' => 'retired enrolment callback',
    'reinstall_agent.php' => 'agent auth', 'report_share.php' => 'share-link token', 'snyk_scan_runner.php' => 'CLI runner',
    'tunnel_daemon.php' => 'CLI daemon', 'uninstall_agent.php' => 'agent auth',
];
$guarded = [];
$seenSessionless = [];
foreach ($web as $f) {
    $src = (string)file_get_contents(TEST_ROOT . '/' . $f);
    if (preg_match('~inc/bootstrap\.php~', $src)) {
        $guarded[] = $f;
        continue;
    }
    $seenSessionless[] = $f;
    if (!isset($sessionless[$f])) {
        T::ok(false, "{$f} does not load inc/bootstrap.php and is not reviewed as sessionless");
        continue;
    }
    $code = (string)preg_replace(['~//[^\n]*~', '~/\*.*?\*/~s', '~#[^\n]*~'], '', $src);
    $readsSession = preg_match('/\$_SESSION\s*\[|session_start\s*\(|inc\/auth\.php|requireLogin|isLoggedIn/', $code)
        && $f !== 'api/v1/index.php';
    T::ok(!$readsSession, "{$f} is sessionless ({$sessionless[$f]})");
}
$v1 = (string)file_get_contents(TEST_ROOT . '/api/v1/index.php');
T::ok(str_contains($v1, 'session_abort()') && str_contains($v1, '$_SESSION = [];'), 'api/v1/index.php discards any session before authenticating the token');
T::eq([], array_values(array_diff(array_keys($sessionless), $seenSessionless)), 'every listed sessionless script still exists and is still sessionless');

$allow = CUSTOMER_PORTAL_PAGES;
foreach ($allow as $p) {
    T::ok(in_array($p, $guarded, true), "allow-listed {$p} loads inc/bootstrap.php (the guard runs)");
}
$refused = 0;
$notRefused = [];
foreach ($guarded as $f) {
    if (in_array($f, $allow, true)) {
        continue;
    }
    $methods = preg_match('~^(api|ajax)/~', $f) ? ['GET', 'POST'] : ['GET'];
    $extraPost = [];
    if ($f === 'saml_acs.php') {
        // Its GET and the cross-site first step never load the bootstrap or a session (sessionless by design); the
        // same-site step that does (opnmgr_relay=1) must meet the guard.
        $methods = ['POST'];
        $extraPost = ['opnmgr_relay' => '1', 'SAMLResponse' => 'PHNhbWw+'];
    }
    foreach ($methods as $m) {
        $r = cp_call($f, $cA['session'], ['method' => $m, 'post' => $extraPost + ['csrf_token' => 'cptok', 'csrf' => 'cptok', 'firewall_id' => $T['B']['fw']],
            'get' => ['id' => $T['B']['fw'], 'firewall_id' => $T['B']['fw']]]);
        if (cp_denied($r)) {
            $refused++;
        } else {
            $notRefused[] = "{$m} {$f} ({$r['status']})";
        }
    }
}
T::eq([], $notRefused, "every other script answers the guard's 403 ({$refused} requests refused)");
T::ok($refused > 300, 'the guard refused more than 300 page and endpoint requests');
$audited = db()->prepare("SELECT COUNT(*) FROM audit_log WHERE action = 'authz.customer_denied' AND user_id = ? AND customer_id = ?");
$audited->execute([$cA['id'], $T['A']['cust']]);
T::ok((int)$audited->fetchColumn() >= $refused, 'each refusal is audited with the customer');
$fw = db()->prepare('SELECT COUNT(*) FROM firewall_commands WHERE firewall_id IN (?, ?)');
$fw->execute([$T['A']['fw'], $T['B']['fw']]);
T::eq(0, (int)$fw->fetchColumn(), 'and nothing was queued for any firewall');

// The script must be the one the URL names: a PATH_INFO suffix or a mismatched SCRIPT_NAME is refused.
$r = cp_call('dashboard.php', $cA['session'], ['server' => ['SCRIPT_NAME' => '/dashboard.php/portal/index.php']]);
T::ok(cp_denied($r), 'dashboard.php with a /portal/index.php path suffix is refused');
$r = call_endpoint('portal/index.php', ['method' => 'GET', 'session' => $cA['session'], 'server' => ['SCRIPT_FILENAME' => TEST_ROOT . '/dashboard.php']]);
T::ok(cp_denied($r), 'a URL naming a portal page but running dashboard.php is refused');
$r = call_endpoint('portal/index.php', ['method' => 'GET', 'session' => $cA['session'], 'server' => ['SCRIPT_FILENAME' => '/nonexistent/x.php']]);
T::ok(cp_denied($r), 'an unresolvable script is refused (fail closed)');

// ---------------------------------------------------------------------------------------------------------------------
T::group('The portal shows only the account\'s own customer');
// ---------------------------------------------------------------------------------------------------------------------
$foreign = [$T['B']['name'], "cpfwB{$tag}", "AlertTitleB{$tag}", "PubReportB{$tag}", "UnpubReportB{$tag}", "UnpubReportA{$tag}",
            '198.51.100.71', '203.0.113.71', '192.0.2.99', $admin['username']];
foreach (['portal/index.php', 'portal/alerts.php', 'portal/reports.php', 'portal/account.php', 'portal/firewall.php'] as $p) {
    $r = cp_call($p, $cA['session'], ['get' => ['id' => $T['A']['fw']]]);
    T::eq(200, $r['status'], "{$p}: 200 for the customer");
    $leak = array_values(array_filter($foreign, fn($s) => str_contains($r['body'], $s)));
    T::eq([], $leak, "{$p}: nothing of the other customer, no unpublished report, no address, no staff name");
    T::ok(str_contains($r['body'], $T['A']['name']) && !str_contains($r['body'], 'unsafe-inline'), "{$p}: names its own customer");
}
$r = cp_call('portal/index.php', $cA['session']);
T::ok(str_contains($r['body'], "cpfwA{$tag}") && str_contains($r['body'], "AlertTitleA{$tag}") && str_contains($r['body'], "PubReportA{$tag}"),
    'overview: own firewall, own open alert, own published report');
T::ok(str_contains($r['body'], 'Update available (26.7.2)') && str_contains($r['body'], 'Online'), 'overview: online state and update status');
T::ok(!preg_match('~href="/(dashboard|firewall_details|firewalls|settings|users|logs|backup|tunnel)~', $r['body']), 'no link to a staff page');
$r = call_endpoint('portal/index.php', ['method' => 'GET', 'session' => $cA['session'], 'capture_csp' => true,
    'server' => ['SCRIPT_FILENAME' => TEST_ROOT . '/portal/index.php']]);
T::ok(is_string($r['csp']) && str_contains($r['csp'], "script-src 'self' 'nonce-") && !preg_match('/script-src[^;]*unsafe-inline/', $r['csp']),
    'the strict script policy is sent');
T::ok(!preg_match('/\son[a-z]+\s*=/i', $r['body']) && !preg_match('/<script(?![^>]*\b(src|nonce)=)/i', $r['body']), 'no inline handler, no script without the nonce');

T::group('Another customer\'s id answers 404, like a missing one');
$missing = 2000000000;
$a = cp_call('portal/firewall.php', $cA['session'], ['get' => ['id' => $T['B']['fw']]]);
$b = cp_call('portal/firewall.php', $cA['session'], ['get' => ['id' => $missing]]);
T::ok($a['status'] === 404 && $b['status'] === 404 && $a['body'] === $b['body'], 'firewall of customer B: 404, same body as a missing firewall');
T::eq(200, cp_call('portal/firewall.php', $cB['session'], ['get' => ['id' => $T['B']['fw']]])['status'], 'customer B opens its own firewall');
foreach (['' => [], 'frame' => ['frame' => '1'], 'csv' => ['fmt' => 'csv'], 'html' => ['fmt' => 'html']] as $label => $extra) {
    $x = cp_call('portal/report.php', $cA['session'], ['get' => ['id' => $T['B']['pub']] + $extra]);
    $y = cp_call('portal/report.php', $cA['session'], ['get' => ['id' => $missing] + $extra]);
    $z = cp_call('portal/report.php', $cA['session'], ['get' => ['id' => $T['A']['unpub']] + $extra]);
    T::ok($x['status'] === 404 && $y['status'] === 404 && $z['status'] === 404 && $x['body'] === $y['body'] && $y['body'] === $z['body'],
        "report {$label}: another customer's, a missing and an unpublished own report all answer the same 404");
}
$r = cp_call('portal/report.php', $cA['session'], ['get' => ['id' => $T['A']['pub'], 'frame' => '1']]);
T::ok($r['status'] === 200 && str_contains($r['body'], "cpfwA{$tag}"), 'own published report: the stored, verified HTML is served');
$r = cp_call('portal/report.php', $cA['session'], ['get' => ['id' => $T['A']['pub'], 'fmt' => 'csv']]);
T::ok($r['status'] === 200 && str_starts_with($r['body'], 'table,firewall'), 'and its CSV');
T::eq(404, cp_call('portal/report.php', $cA['session'], ['get' => ['id' => $T['A']['pub'], 'fmt' => 'pdf']])['status'], 'a PDF that was not produced: 404');
$au = db()->prepare("SELECT COUNT(*) FROM audit_log WHERE action = 'report.portal_view' AND user_id = ? AND customer_id = ?");
$au->execute([$cA['id'], $T['A']['cust']]);
T::ok((int)$au->fetchColumn() >= 2, 'report views are audited with the customer');

T::group('Staff are not customers');
foreach (['portal/index.php', 'portal/account.php'] as $p) {
    $r = cp_call($p, $admin['session']);
    T::ok($r['status'] !== 200 && !str_contains($r['body'], $T['A']['name']), "{$p}: a staff session is sent away ({$r['status']})");
}
$r = cp_call('portal/index.php', null);
T::ok($r['status'] !== 200 && !str_contains($r['body'], 'cpfw'), 'portal/index.php: anonymous is sent to sign in');
$staffPages = ['dashboard.php', 'customers.php', 'users.php', 'firewalls.php', 'customer_reports.php'];
foreach ($staffPages as $p) {
    $r = cp_call($p, $admin['session']);
    T::ok($r['status'] === 200 && !cp_denied($r), "{$p}: an administrator is served as before ({$r['status']})");
}
$r = cp_call('dashboard.php', $ro['session']);
T::ok($r['status'] === 200 && !cp_denied($r), 'dashboard.php: a read-only user is served as before');
$r = cp_call('users.php', $admin['session']);
T::ok(str_contains($r['body'], 'id="customer-logins"') && str_contains($r['body'], $T['A']['name']), 'users.php shows the customer logins card with the customer picker');

// ---------------------------------------------------------------------------------------------------------------------
T::group('Customer logins off: no sign-in, sessions end');
// ---------------------------------------------------------------------------------------------------------------------
$pw = 'Portal-pass-' . bin2hex(random_bytes(4));
$cL = cp_user('customer', $T['A']['cust'], $pw, null);
$login = fn() => cp_call('login.php', ['csrf_token' => 'cptok'], ['method' => 'POST',
    'post' => ['username' => $cL['username'], 'password' => $pw, 'csrf_token' => 'cptok'], 'remote_addr' => '203.0.113.' . random_int(20, 250)]);
$signIns = function (bool $ok) use ($cL): int {
    $s = db()->prepare("SELECT COUNT(*) FROM audit_log WHERE action = 'customer.sign_in' AND object_id = ? AND success = ? AND (customer_id IS NOT NULL OR ? = 0)");
    $s->execute([(string)$cL['id'], $ok ? 1 : 0, $ok ? 1 : 0]);
    return (int)$s->fetchColumn();
};
cp_setting('customer_logins_enabled', null);   // no row = off
T::ok(!customer_logins_enabled(), 'no settings row means customer logins are off');
$r = $login();
T::ok(str_contains($r['body'], 'Login Failed') && $signIns(false) === 1 && $signIns(true) === 0, 'sign-in refused while off, audited as a refused customer sign-in');
$r = cp_call('portal/index.php', $cA['session']);
T::ok($r['status'] !== 200 && !str_contains($r['body'], 'cpfwA'), 'an open customer session ends on its next request');
cp_setting('customer_logins_enabled', '0');
T::ok(!customer_logins_enabled(), "'0' is off too");
cp_setting('customer_logins_enabled', '1');
$r = $login();
T::ok(!str_contains($r['body'], 'Login Failed') && $signIns(true) === 1, 'turned on: the same account signs in, audited as a customer sign-in');
db()->prepare('UPDATE users SET customer_id = NULL WHERE id = ?')->execute([$cL['id']]);
$r = $login();
T::ok(str_contains($r['body'], 'Login Failed') && $signIns(false) === 2, 'an account with no customer cannot sign in');
db()->prepare('UPDATE users SET customer_id = ? WHERE id = ?')->execute([$T['A']['cust'], $cL['id']]);
db()->prepare('UPDATE customers SET is_active = 0 WHERE id = ?')->execute([$T['B']['cust']]);
$r = cp_call('portal/index.php', $cB['session']);
T::ok($r['status'] !== 200, 'a session whose customer was deactivated ends');
db()->prepare('UPDATE customers SET is_active = 1 WHERE id = ?')->execute([$T['B']['cust']]);
db()->prepare('UPDATE users SET is_active = 0 WHERE id = ?')->execute([$cL['id']]);
$r = $login();
T::ok(str_contains($r['body'], 'Login Failed'), 'a disabled customer account cannot sign in');
db()->prepare('UPDATE users SET is_active = 1 WHERE id = ?')->execute([$cL['id']]);

// ---------------------------------------------------------------------------------------------------------------------
T::group('Two-factor sign-in');
// ---------------------------------------------------------------------------------------------------------------------
cp_setting('customer_logins_require_mfa', null);   // no row = required
T::ok(customer_logins_require_mfa(), 'no settings row means customer accounts must use two-factor sign-in');
$noTotp = $cL['session'];
$r = cp_call('portal/index.php', $noTotp);
T::ok($r['status'] === 302 || ($r['status'] !== 200 && !str_contains($r['body'], 'cpfwA')), 'without a second factor the overview is withheld');
$auth = (string)file_get_contents(TEST_ROOT . '/inc/auth.php');
T::ok(str_contains($auth, "'/portal/account.php?required=1'"), 'and the account is sent to the portal account page to enrol');
$r = cp_call('portal/account.php', $noTotp, ['get' => ['required' => '1']]);
T::ok($r['status'] === 200 && str_contains($r['body'], 'requires two-factor sign-in'), 'the account page stays reachable and explains why');
$r = cp_call('twofactor_setup.php', $noTotp);
T::ok(cp_denied($r), 'the staff enrolment page is not');
$r = cp_call('portal/account.php', $noTotp, ['method' => 'POST', 'post' => ['csrf' => 'cptok', 'action' => 'totp_start']]);
T::ok($r['status'] === 200 && str_contains($r['body'], '<svg'), 'enrolment starts: a QR code rendered on this server');
$r = cp_call('portal/account.php', $noTotp, ['method' => 'POST', 'post' => ['csrf' => 'cptok', 'action' => 'totp_verify', 'code' => '000000']]);
T::ok(str_contains($r['body'], 'was not accepted'), 'a wrong code does not enrol');
$r = cp_call('portal/account.php', $cA['session'] + [], ['method' => 'POST', 'post' => ['csrf' => 'cptok', 'action' => 'totp_disable', 'code' => '123456']]);
T::ok(str_contains($r['body'], 'requires two-factor sign-in; it cannot be turned off'), 'while required, the second factor cannot be removed');
cp_setting('customer_logins_require_mfa', '0');

T::group('Password change');
$pc = fn(array $p) => cp_call('portal/account.php', $cL['session'], ['method' => 'POST', 'post' => $p + ['csrf' => 'cptok', 'action' => 'change_password']]);
$r = $pc(['current_password' => 'wrong', 'new_password' => str_repeat('n', 14), 'confirm_password' => str_repeat('n', 14)]);
T::ok(str_contains($r['body'], 'current password is not correct'), 'the current password is required');
$r = $pc(['current_password' => $pw, 'new_password' => 'short', 'confirm_password' => 'short']);
T::ok(str_contains($r['body'], 'at least ' . PORTAL_PASSWORD_MIN), 'a short password is refused');
$r = cp_call('portal/account.php', $cL['session'], ['method' => 'POST', 'post' => ['csrf' => 'wrong', 'action' => 'change_password',
    'current_password' => $pw, 'new_password' => str_repeat('n', 14), 'confirm_password' => str_repeat('n', 14)]]);
T::ok(str_contains($r['body'], 'session expired'), 'a bad CSRF token changes nothing');
$new = 'New-portal-pass-' . bin2hex(random_bytes(4));
$r = $pc(['current_password' => $pw, 'new_password' => $new, 'confirm_password' => $new]);
$h = db()->prepare('SELECT password FROM users WHERE id = ?');
$h->execute([$cL['id']]);
T::ok(str_contains($r['body'], 'Password changed') && password_verify($new, (string)$h->fetchColumn()), 'the password changes');
$r = cp_call('portal/index.php', $cL['session']);
T::ok($r['status'] !== 200, 'and other sessions of the account end (session version moved)');

// ---------------------------------------------------------------------------------------------------------------------
T::group('API tokens are for staff only');
// ---------------------------------------------------------------------------------------------------------------------
$res = papi_token_create($cA['id'], 'customer token', 30, ['read']);
T::ok(!$res['ok'] && str_contains($res['error'], 'staff'), 'papi_token_create() refuses a customer account');
$r = cp_call('profile.php', $cA['session'], ['method' => 'POST', 'post' => ['csrf' => 'cptok', 'action' => 'api_token_create', 'token_name' => 'x']]);
T::ok(cp_denied($r), 'profile.php, where tokens are made, is refused to a customer session');
$n = db()->prepare('SELECT COUNT(*) FROM api_tokens WHERE user_id = ?');
$n->execute([$cA['id']]);
T::eq(0, (int)$n->fetchColumn(), 'no token exists for the customer account');
// A token planted directly in the database for a customer account (e.g. an account converted by hand) is refused.
$tok = papi_generate_token();
db()->prepare("INSERT INTO api_tokens (user_id, name, token_prefix, token_sha256, scopes) VALUES (?, 'planted', ?, ?, 'read')")
    ->execute([$cA['id'], substr($tok, 0, 12), papi_token_hash($tok)]);
cp_setting('public_api_enabled', '1');
$auth = papi_authenticate(['HTTP_AUTHORIZATION' => 'Bearer ' . $tok, 'REMOTE_ADDR' => '203.0.113.9']);
T::ok(!$auth['ok'] && $auth['status'] === 401, 'a customer account\'s token is refused by the API (401), never mapped to a staff role');
[$status] = papi_handle(['HTTP_AUTHORIZATION' => 'Bearer ' . $tok, 'REMOTE_ADDR' => '203.0.113.9', 'REQUEST_METHOD' => 'GET'], ['route' => '/firewalls']);
T::eq(401, $status, 'GET /firewalls with it: 401');
$staffTok = papi_token_create($ro['id'], 'staff token', 30, ['read']);
T::ok($staffTok['ok'], 'a staff account still gets a token');
$sa = papi_authenticate(['HTTP_AUTHORIZATION' => 'Bearer ' . $staffTok['token'], 'REMOTE_ADDR' => '203.0.113.9']);
T::ok($sa['ok'] && $sa['user']['role'] === 'readonly', 'and it authenticates with its role');
$_SESSION = [];

// ---------------------------------------------------------------------------------------------------------------------
T::group('Administration: customer accounts and publishing');
// ---------------------------------------------------------------------------------------------------------------------
$post = fn(array $p, array $s) => cp_call('users.php', $s, ['method' => 'POST', 'post' => $p + ['csrf' => 'cptok']]);
$uname = '__cp_new' . $tag;
$accountPassword = 'Portal-1-' . bin2hex(random_bytes(16));
$r = $post(['add_customer_user' => '1', 'username' => $uname, 'password' => $accountPassword, 'customer_id' => $T['B']['cust']], $admin['session']);
$u = db()->prepare('SELECT id, role, customer_id FROM users WHERE username = ?');
$u->execute([$uname]);
$row = $u->fetch(PDO::FETCH_ASSOC);
T::ok($row && $row['role'] === 'customer' && (int)$row['customer_id'] === $T['B']['cust'], 'an administrator creates a customer account for one customer');
$au = db()->prepare("SELECT COUNT(*) FROM audit_log WHERE action = 'user.create' AND object_id = ? AND customer_id = ?");
$au->execute([(string)$row['id'], $T['B']['cust']]);
T::eq(1, (int)$au->fetchColumn(), 'and it is audited with the customer');
$r = $post(['add_customer_user' => '1', 'username' => $uname . 'x', 'password' => 'short', 'customer_id' => $T['B']['cust']], $admin['session']);
$r2 = $post(['add_customer_user' => '1', 'username' => $uname . 'y', 'password' => $accountPassword, 'customer_id' => 0], $admin['session']);
$c = db()->prepare('SELECT COUNT(*) FROM users WHERE username IN (?, ?)');
$c->execute([$uname . 'x', $uname . 'y']);
T::eq(0, (int)$c->fetchColumn(), 'a short password or no customer creates nothing');
$r = $post(['add_customer_user' => '1', 'username' => $uname . 'z', 'password' => $accountPassword, 'customer_id' => $T['B']['cust']], $ro['session']);
$c->execute([$uname . 'z', $uname . 'z']);
T::eq(0, (int)$c->fetchColumn(), 'a read-only user cannot create one');
$r = $post(['edit_user' => '1', 'user_id' => $row['id'], 'username' => $uname, 'first_name' => '', 'last_name' => '', 'email' => '', 'role' => 'admin', 'password' => ''], $admin['session']);
$u->execute([$uname]);
T::eq('customer', $u->fetch(PDO::FETCH_ASSOC)['role'], 'editing a customer account cannot promote it to a staff role');
$r = $post(['set_active' => 'deactivate', 'user_id' => $row['id']], $admin['session']);
$a = db()->prepare('SELECT is_active FROM users WHERE id = ?');
$a->execute([$row['id']]);
T::eq(0, (int)$a->fetchColumn(), 'an administrator disables it with the existing action');
db()->prepare('DELETE FROM users WHERE id = ?')->execute([$row['id']]);

cp_setting('customer_logins_enabled', null);
$r = $post(['customer_login_settings' => '1', 'customer_logins_enabled' => '1'], $admin['session']);
T::ok(customer_logins_enabled() && !customer_logins_require_mfa(), 'the switches are saved (on; two-factor unticked = not required)');
$au = db()->query("SELECT COUNT(*) FROM audit_log WHERE action LIKE 'settings.%' AND message LIKE '%customer_logins_enabled%'")->fetchColumn();
T::ok((int)$au >= 1, 'the change is audited');
$r = $post(['customer_login_settings' => '1', 'customer_logins_require_mfa' => '1'], $ro['session']);
T::ok(customer_logins_enabled(), 'a read-only user cannot change them');
cp_setting('customer_logins_require_mfa', '0');

$pub = fn(string $act, int $id, array $s) => cp_call('customer_report.php', $s, ['method' => 'POST', 'get' => ['id' => $id], 'post' => ['csrf' => 'cptok', 'action' => $act]]);
$isPub = function (int $id): bool {
    $s = db()->prepare('SELECT portal_published_at IS NOT NULL FROM reports WHERE id = ?');
    $s->execute([$id]);
    return (bool)(int)$s->fetchColumn();
};
$pub('portal_publish', $T['A']['unpub'], $ro['session']);
T::ok(!$isPub($T['A']['unpub']), 'a read-only user cannot publish a report to the portal');
$pub('portal_publish', $T['A']['unpub'], $admin['session']);
T::ok($isPub($T['A']['unpub']), 'an administrator publishes it');
$r = cp_call('portal/reports.php', $cA['session']);
T::ok(str_contains($r['body'], "UnpubReportA{$tag}"), 'and the customer sees it');
$pub('portal_withdraw', $T['A']['unpub'], $admin['session']);
T::ok(!$isPub($T['A']['unpub']), 'withdrawing hides it again');
T::eq(404, cp_call('portal/report.php', $cA['session'], ['get' => ['id' => $T['A']['unpub']]])['status'], 'a withdrawn report answers 404');

// ---------------------------------------------------------------------------------------------------------------------
T::group('Single sign-on is for staff');
// ---------------------------------------------------------------------------------------------------------------------
require_once TEST_ROOT . '/inc/sso_oidc.php';
$cfg = ['issuer' => 'https://idp.example.test', 'allowed_domains' => [], 'link_by_email' => true, 'auto_provision' => false,
        'role_sync' => true, 'role_claim' => 'groups', 'role_map' => ['staff' => 'admin'], 'default_role' => '', 'enabled' => true, 'local_login' => false];
$sub = 'sub-' . $tag;
db()->prepare('UPDATE users SET oidc_issuer = ?, oidc_subject = ?, oidc_link_key = ? WHERE id = ?')
    ->execute([$cfg['issuer'], $sub, sso_oidc_link_key($cfg['issuer'], $sub), $cA['id']]);
$res = sso_oidc_resolve_user(['sub' => $sub, 'groups' => ['staff']], $cfg);
$role = db()->prepare('SELECT role FROM users WHERE id = ?');
$role->execute([$cA['id']]);
T::ok($res['user'] === null && $role->fetchColumn() === 'customer', 'a customer account linked to an identity is refused, and role sync never promotes it');
db()->prepare('UPDATE users SET email = ? WHERE id = ?')->execute(["cp{$tag}@example.test", $cB['id']]);
$res = sso_oidc_resolve_user(['sub' => 'other-' . $tag, 'email' => "cp{$tag}@example.test", 'email_verified' => true], $cfg);
$l = db()->prepare('SELECT oidc_link_key FROM users WHERE id = ?');
$l->execute([$cB['id']]);
T::ok($res['user'] === null && $l->fetchColumn() === null, 'link-by-e-mail does not link a customer account');
T::ok(sso_oidc_local_login_permitted(['role' => 'customer'], $cfg), 'with staff local sign-in turned off, a customer account still signs in with its password');
T::ok(!sso_oidc_local_login_permitted(['role' => 'technician'], $cfg), 'while a technician does not (unchanged)');

// LDAP and SAML resolve accounts through inc/sso_accounts.php: the same rule applies there.
require_once TEST_ROOT . '/inc/sso_accounts.php';
$scfg = ['link_by_email' => true, 'auto_provision' => false, 'role_sync' => true, 'role_map' => ['staff' => 'admin'], 'default_role' => ''];
foreach (['ldap', 'saml'] as $m) {
    $idn = ['method' => $m, 'provider' => 'idp-' . $m, 'subject' => "{$m}-sub-{$tag}", 'email' => "cp{$tag}@example.test", 'groups' => ['staff']];
    $res = sso_resolve_identity($idn, $scfg);
    $n = db()->prepare('SELECT COUNT(*) FROM sso_identities WHERE user_id = ?');
    $n->execute([$cB['id']]);
    T::ok($res['user'] === null && (int)$n->fetchColumn() === 0, "{$m}: link-by-e-mail does not link a customer account");
    db()->prepare('INSERT INTO sso_identities (user_id, method, provider, subject, link_key) VALUES (?, ?, ?, ?, ?)')
        ->execute([$cA['id'], $m, $idn['provider'], $idn['subject'], sso_link_key($m, $idn['provider'], $idn['subject'])]);
    $res = sso_resolve_identity(['email' => null] + $idn, $scfg);
    $role->execute([$cA['id']]);
    T::ok($res['user'] === null && $role->fetchColumn() === 'customer', "{$m}: a customer account linked to an identity is refused and never promoted");
}
T::ok(sso_local_login_permitted(['role' => 'customer']), 'a customer account keeps password sign-in whatever the LDAP/SAML settings');

exit(T::summary());
