<?php
/**
 * Regression suite for the items the second review of 2026-12-15 and the performance review deferred
 * (docs/SECURITY_REVIEW_2026-12-15b.md "Resolved after the review", docs/PERFORMANCE.md).
 *
 * Run with: tests/lib/make_test_db.sh opnsense_fw_test_dsec && DB_NAME=opnsense_fw_test_dsec php tests/deferred_security_ops_test.php
 *
 * Each item goes through the real code: the AI provider call and model listing against a local mock Ollama (php -S on
 * 127.0.0.1), the GeoIP lookup through its seam (no remote call), login(), customers.php, doc_viewer.php, the pages
 * under the new Content-Security-Policy, and cron/report_run.php, scripts/check_backup_health.php,
 * cron/prune_telemetry.php and agent_checkin.php as processes / requests against the test database. Nothing outside
 * this machine is contacted.
 */

putenv('OPNMGR_MASTER_KEY=' . base64_encode(random_bytes(32)));
require_once __DIR__ . '/bootstrap.php';
require_once TEST_ROOT . '/inc/bootstrap_agent.php';
require_once TEST_ROOT . '/inc/secrets.php';
require_once TEST_ROOT . '/inc/scope.php';
require_once TEST_ROOT . '/inc/crypto.php';
require_once __DIR__ . '/lib/cli_jobs.php';

if (strpos((string)db()->query('SELECT DATABASE()')->fetchColumn(), 'opnsense_fw_test') !== 0) {
    fwrite(STDERR, "Refusing: not connected to a test database\n");
    exit(2);
}

$tag = '__dsec' . bin2hex(random_bytes(3));
$csrf = str_repeat('e', 64);
$made = ['users' => [], 'customers' => [], 'firewalls' => [], 'settings' => [], 'docs' => [], 'jobs' => []];
$restoreTasks = job_save_task_rows(['report_run', 'check_backup_health', 'prune_telemetry']);
$tmp = sys_get_temp_dir() . '/dsec-' . getmypid() . '-' . bin2hex(random_bytes(3));
mkdir($tmp, 0700, true);

register_shutdown_function(function () use (&$made, $restoreTasks, $tmp) {
    $del = function (string $sql, array $ids) { foreach ($ids as $id) { try { db()->prepare($sql)->execute([$id]); } catch (Throwable $e) {} } };
    foreach (['firewall_gateway_events', 'firewall_vpn_events', 'backups', 'system_logs', 'firewall_agents', 'agent_request_nonces',
              'firewall_commands', 'audit_log'] as $t) {
        $del("DELETE FROM {$t} WHERE firewall_id = ?", $made['firewalls']);
    }
    $del('DELETE FROM firewalls WHERE id = ?', $made['firewalls']);
    $del('DELETE FROM user_customer_scopes WHERE user_id = ?', $made['users']);
    $del('DELETE FROM users WHERE id = ?', $made['users']);
    $del('DELETE FROM user_customer_scopes WHERE customer_id = ?', $made['customers']);
    $del('DELETE FROM customers WHERE id = ?', $made['customers']);
    $del('DELETE FROM documentation_pages WHERE page_key = ?', $made['docs']);
    $del('DELETE FROM report_jobs WHERE id = ?', $made['jobs']);
    foreach ($made['settings'] as $name => $old) {
        if ($old === null) {
            db()->prepare('DELETE FROM settings WHERE name = ?')->execute([$name]);
        } else {
            db()->prepare('INSERT INTO settings (name, value) VALUES (?, ?) ON DUPLICATE KEY UPDATE value = VALUES(value)')->execute([$name, $old]);
        }
    }
    try { db()->exec("DELETE FROM login_attempts WHERE username LIKE '__dsec%'"); } catch (Throwable $e) {}
    $restoreTasks();
    job_rmtree($tmp);
});

function dsec_setting(string $name, ?string $value): void {
    global $made;
    if (!array_key_exists($name, $made['settings'])) {
        $s = db()->prepare('SELECT value FROM settings WHERE name = ?');
        $s->execute([$name]);
        $v = $s->fetchColumn();
        $made['settings'][$name] = $v === false ? null : (string)$v;
    }
    if ($value === null) {
        db()->prepare('DELETE FROM settings WHERE name = ?')->execute([$name]);
    } else {
        db()->prepare('INSERT INTO settings (name, value) VALUES (?, ?) ON DUPLICATE KEY UPDATE value = VALUES(value)')->execute([$name, $value]);
    }
}
function dsec_get_setting(string $name): ?string {
    $s = db()->prepare('SELECT value FROM settings WHERE name = ?');
    $s->execute([$name]);
    $v = $s->fetchColumn();
    return $v === false ? null : (string)$v;
}
function dsec_user(string $role, string $password = 'x'): array {
    global $made, $tag, $csrf;
    $name = $tag . '_' . $role . bin2hex(random_bytes(2));
    db()->prepare('INSERT INTO users (username, password, role, is_active, totp_secret) VALUES (?, ?, ?, 1, ?)')
        ->execute([$name, $password, $role, $role === 'admin' ? 'JBSWY3DPEHPK3PXP' : null]);
    $id = $made['users'][] = (int)db()->lastInsertId();
    return ['user_id' => $id, 'username' => $name, 'role' => $role, 'session_version' => 0, 'twofa_verified' => true,
            'login_time' => time(), 'last_activity' => time(), 'last_regenerated' => time(), 'csrf_token' => $csrf,
            'created_at' => time(), 'initiated' => true, 'user_agent' => ''];
}
function dsec_customer(string $name): int {
    global $made;
    db()->prepare('INSERT INTO customers (name) VALUES (?)')->execute([$name]);
    return $made['customers'][] = (int)db()->lastInsertId();
}

$admin = dsec_user('admin');

// ---------------------------------------------------------------------------------------------------------------------
T::group('1. Ollama endpoint goes through the integrations SSRF guard');

$mockDir = "{$tmp}/ollama";
mkdir($mockDir);
file_put_contents("{$mockDir}/router.php", <<<'PHP'
<?php
file_put_contents(__DIR__ . '/hits.log', $_SERVER['REQUEST_URI'] . "\n", FILE_APPEND | LOCK_EX);
header('Content-Type: application/json');
$uri = parse_url($_SERVER['REQUEST_URI'], PHP_URL_PATH);
if ($uri === '/api/generate') { echo json_encode(['response' => 'mock-ollama-says-hello']); exit; }
if ($uri === '/api/tags') { echo json_encode(['models' => [['name' => 'llama3:8b'], ['name' => 'mistral']]]); exit; }
if ($uri === '/redirect/api/generate') { http_response_code(302); header('Location: http://169.254.169.254/'); exit; }
http_response_code(404);
PHP);
$port = random_int(20000, 40000);
$srv = proc_open([PHP_BINARY, '-S', "127.0.0.1:{$port}", "{$mockDir}/router.php"],
    [0 => ['file', '/dev/null', 'r'], 1 => ['file', '/dev/null', 'w'], 2 => ['file', '/dev/null', 'w']], $pipes, $mockDir);
register_shutdown_function(function () use ($srv) { proc_terminate($srv); });
for ($i = 0; $i < 50; $i++) { if (@fsockopen('127.0.0.1', $port)) { break; } usleep(100000); }
$hits = fn() => count(array_filter(explode("\n", (string)@file_get_contents("{$mockDir}/hits.log"))));
$ollama = "http://127.0.0.1:{$port}";

require_once TEST_ROOT . '/api/ai_scan.php';
dsec_setting('ai_ollama_allow_private', null);
$err = '';
try { callOllama($ollama, 'llama3', 'hi'); } catch (Throwable $e) { $err = $e->getMessage(); }
T::ok($err !== '' && $hits() === 0, 'by default a loopback Ollama endpoint is refused before any connection (' . $err . ')');
T::ok(str_contains($err, 'Allow a private-network Ollama endpoint'), 'and the refusal names the opt-in');

dsec_setting('ai_ollama_allow_private', '1');
$out = '';
try { $out = callOllama($ollama, 'llama3', 'hi'); } catch (Throwable $e) { $out = 'error: ' . $e->getMessage(); }
T::eq('mock-ollama-says-hello', $out, 'with the private-network opt-in the same endpoint is used (real request to the mock)');

foreach (['http://169.254.169.254' => 'link-local / cloud metadata', 'http://[fe80::1]:11434' => 'IPv6 link-local'] as $u => $what) {
    $err = '';
    try { callOllama($u, 'm', 'p'); } catch (Throwable $e) { $err = $e->getMessage(); }
    T::ok(str_contains($err, 'blocked') && str_contains($err, 'link-local'), "{$what} stays refused even with the opt-in");
}
$before = $hits();
$err = '';
try { callOllama("{$ollama}/redirect", 'm', 'p'); } catch (Throwable $e) { $err = $e->getMessage(); }
T::ok(str_contains($err, 'redirect not followed') && $hits() === $before + 1, 'a redirect from the endpoint is not followed');
foreach (['file:///etc/passwd' => 'file: scheme', "http://u:p@127.0.0.1:{$port}" => 'credentials in the URL', "{$ollama}?x=1" => 'a query string',
          'gopher://127.0.0.1:11211/' => 'gopher: scheme'] as $u => $what) {
    $err = '';
    try { callOllama($u, 'm', 'p'); } catch (Throwable $e) { $err = $e->getMessage(); }
    T::ok($err !== '' && $hits() === $before + 1, "{$what} is refused without a request");
}

// The model listing (api/ai_models.php) reads the stored endpoint and goes through the same guard.
db()->exec("DELETE FROM ai_settings WHERE provider = 'ollama'");
db()->prepare('INSERT INTO ai_settings (provider, api_key, model, is_active) VALUES (?, ?, ?, 0)')->execute(['ollama', opnmgr_encrypt($ollama), 'llama3']);
register_shutdown_function(fn() => db()->exec("DELETE FROM ai_settings WHERE provider = 'ollama'"));
dsec_setting('ai_ollama_allow_private', null);
$r = call_endpoint('api/ai_models.php', ['session' => $admin, 'body' => ['provider' => 'ollama', 'csrf' => $csrf]]);
T::ok(($r['json']['success'] ?? null) === false && str_contains((string)($r['json']['error'] ?? ''), 'private-network'),
    'model listing: the stored loopback endpoint is refused without the opt-in');
dsec_setting('ai_ollama_allow_private', '1');
$r = call_endpoint('api/ai_models.php', ['session' => $admin, 'body' => ['provider' => 'ollama', 'csrf' => $csrf]]);
T::ok(($r['json']['success'] ?? null) === true && in_array('llama3:8b', $r['json']['models'] ?? [], true), 'model listing: allowed with the opt-in, from the stored endpoint');

// Settings > AI: the opt-in is an audited setting behind the page's permission and CSRF check.
dsec_setting('ai_ollama_allow_private', null);
$r = call_endpoint('ai_settings.php', ['session' => $admin, 'post' => ['csrf' => $csrf, 'save_ollama_network' => '1', 'ai_ollama_allow_private' => '1']]);
T::eq('1', dsec_get_setting('ai_ollama_allow_private'), 'ai_settings.php turns the opt-in on');
$r = call_endpoint('ai_settings.php', ['session' => $admin, 'post' => ['csrf' => 'wrong', 'save_ollama_network' => '1']]);
T::eq('1', dsec_get_setting('ai_ollama_allow_private'), 'a request without the CSRF token changes nothing');
$r = call_endpoint('ai_settings.php', ['session' => $admin, 'post' => ['csrf' => $csrf, 'save_ollama_network' => '1']]);
T::eq('0', dsec_get_setting('ai_ollama_allow_private'), 'and turns it off');
$r = call_endpoint('ai_settings.php', ['session' => $admin, 'post' => ['csrf' => $csrf, 'save_ai_provider' => '1', 'provider' => 'ollama',
    'model' => 'llama3', 'api_key' => 'file:///etc/passwd']]);
T::ok(str_contains($r['body'], 'Ollama endpoint not saved'), 'an Ollama endpoint that is not an http(s) URL is not saved');
$tech = dsec_user('technician');
$r = call_endpoint('ai_settings.php', ['session' => $tech, 'post' => ['csrf' => $csrf, 'save_ollama_network' => '1', 'ai_ollama_allow_private' => '1']]);
T::eq('0', dsec_get_setting('ai_ollama_allow_private'), 'a technician (no ai.manage) cannot turn it on');

// ---------------------------------------------------------------------------------------------------------------------
T::group('2. GeoIP: HTTPS where the provider offers it, plain HTTP only as an opt-in, off by default');

require_once TEST_ROOT . '/inc/geoip.php';
$geoCalls = [];
$GLOBALS['OPNMGR_GEOIP_FETCH'] = function (string $ip, string $url = '') use (&$geoCalls) {
    $geoCalls[] = $url;
    return json_encode(['status' => 'success', 'lat' => 1.5, 'lon' => 2.5, 'city' => 'C', 'country' => 'D', 'isp' => 'I']);
};
dsec_setting('geoip_lookup_mode', null);
dsec_setting('geoip_ipapi_key', null);
T::ok(geoip_lookup('8.8.8.8') === false && $geoCalls === [], 'with no setting no lookup is made (the free endpoint is plain HTTP)');
$budget = 3;
db()->prepare('DELETE FROM geocode_cache WHERE address_hash = ?')->execute([hash('sha256', 'geoip:8.8.4.4')]);
T::ok(geoip_lookup_cached('8.8.4.4', $budget) === false && $budget === 3 && $geoCalls === [], 'the cached lookup spends no budget and calls nothing');
$c = db()->prepare('SELECT COUNT(*) FROM geocode_cache WHERE address_hash = ?');
$c->execute([hash('sha256', 'geoip:8.8.4.4')]);
T::eq(0, (int)$c->fetchColumn(), 'and caches no failure, so turning lookups on takes effect at once');

dsec_setting('geoip_lookup_mode', 'https');
T::ok(geoip_lookup('8.8.8.8') === false && $geoCalls === [], 'HTTPS chosen without a key: no lookup (never a silent fall back to HTTP)');
save_secret_setting('geoip_ipapi_key', 'AbC123key');
$loc = geoip_lookup('8.8.8.8');
T::ok($loc && count($geoCalls) === 1 && str_starts_with($geoCalls[0], 'https://pro.ip-api.com/json/8.8.8.8?') && str_contains($geoCalls[0], 'key=AbC123key'),
    'HTTPS mode queries https://pro.ip-api.com with the key');
T::ok(dsec_get_setting('geoip_ipapi_key') !== 'AbC123key', 'the key is stored encrypted');
dsec_setting('geoip_lookup_mode', 'http');
$geoCalls = [];
geoip_lookup('8.8.8.8');
T::ok(count($geoCalls) === 1 && str_starts_with($geoCalls[0], 'http://ip-api.com/json/8.8.8.8?'), 'plain HTTP only when explicitly chosen');
dsec_setting('geoip_lookup_mode', 'bogus');
$geoCalls = [];
T::ok(geoip_lookup('8.8.8.8') === false && $geoCalls === [], 'an unknown mode is off');
unset($GLOBALS['OPNMGR_GEOIP_FETCH']);

dsec_setting('geoip_lookup_mode', null);
dsec_setting('geoip_ipapi_key', null);
$r = call_endpoint('settings.php', ['session' => $admin, 'post' => ['csrf' => $csrf, 'save_geoip' => '1', 'geoip_lookup_mode' => 'https', 'geoip_ipapi_key' => '']]);
T::eq(null, dsec_get_setting('geoip_lookup_mode'), 'settings.php refuses HTTPS without a key');
$r = call_endpoint('settings.php', ['session' => $admin, 'post' => ['csrf' => $csrf, 'save_geoip' => '1', 'geoip_lookup_mode' => 'https', 'geoip_ipapi_key' => 'Key9876']]);
T::ok(dsec_get_setting('geoip_lookup_mode') === 'https' && get_secret_setting('geoip_ipapi_key') === 'Key9876' && dsec_get_setting('geoip_ipapi_key') !== 'Key9876',
    'settings.php stores the mode and the encrypted key');
T::ok(!str_contains($r['body'], 'Key9876'), 'and never writes the key into the page');

// ---------------------------------------------------------------------------------------------------------------------
T::group('3. Login: one password hash for known and unknown user names');

T::ok(defined('AUTH_DUMMY_PASSWORD_HASH') && function_exists('auth_password_verify'), 'login() has one password check for every attempt (auth_password_verify)');
if (defined('AUTH_DUMMY_PASSWORD_HASH')) {
$info = password_get_info(AUTH_DUMMY_PASSWORD_HASH);
$fresh = password_get_info(password_hash('x', PASSWORD_DEFAULT));
T::ok($info['algo'] === $fresh['algo'] && $info['options'] === $fresh['options'] && !password_needs_rehash(AUTH_DUMMY_PASSWORD_HASH, PASSWORD_DEFAULT),
    'the dummy hash has the algorithm and cost password_hash() uses now (same work as a real account)');
$known = dsec_user('technician', password_hash('right-password-1', PASSWORD_DEFAULT));
$sso = dsec_user('technician', 'x');   // not a hash: an account that signs in with SSO only
$count = fn() => (int)($GLOBALS['OPNMGR_AUTH_VERIFY_COUNT'] ?? 0);
foreach ([['__dsec_nobody_' . bin2hex(random_bytes(3)), 'unknown user name'], [$known['username'], 'known user, wrong password'],
          [$sso['username'], 'account without a password hash']] as [$u, $what]) {
    $n = $count();
    $res = login($u, 'wrong-password');
    T::ok($res === false && $count() === $n + 1, "{$what}: refused after exactly one password_verify()");
}
}

// Lockout still applies to unknown user names (login.php, BruteForceProtection).
$ghost = '__dsec_ghost_' . bin2hex(random_bytes(3));
$guest = ['csrf_token' => $csrf, 'created_at' => time(), 'initiated' => true, 'last_regenerated' => time(), 'user_agent' => ''];
$bodies = [];
for ($i = 0; $i < 6; $i++) {
    $bodies[] = call_endpoint('login.php', ['session' => $guest, 'post' => ['csrf_token' => $csrf, 'username' => $ghost, 'password' => 'nope']])['body'];
}
T::ok(str_contains($bodies[0], 'Login Failed') && str_contains($bodies[5], 'Account Locked'), 'an unknown user name is still locked out after the maximum attempts');

// ---------------------------------------------------------------------------------------------------------------------
T::group('4. A scoped technician who creates a customer gets it in their own scope');

$custA = dsec_customer($tag . ' A');
$scopedTech = dsec_user('technician');
scope_set_customers($scopedTech['user_id'], [$custA]);
$name = $tag . ' new by scoped';
$r = call_endpoint('customers.php', ['session' => $scopedTech, 'post' => ['csrf' => $csrf, 'add_customer' => '1', 'name' => $name, 'is_active' => '1']]);
$s = db()->prepare('SELECT id FROM customers WHERE name = ?');
$s->execute([$name]);
$newId = (int)$s->fetchColumn();
if ($newId) { $made['customers'][] = $newId; }
$sc = db()->prepare('SELECT customer_id FROM user_customer_scopes WHERE user_id = ? ORDER BY customer_id');
$sc->execute([$scopedTech['user_id']]);
$scopeNow = array_map('intval', $sc->fetchAll(PDO::FETCH_COLUMN));
T::ok($newId > 0 && $scopeNow === [$custA, $newId], 'the new customer is added to the creator\'s scope (and nothing else is)');
$r = call_endpoint('customers.php', ['session' => $scopedTech, 'post' => ['csrf' => $csrf, 'edit_customer' => '1', 'customer_id' => (string)$newId,
    'name' => $name . ' renamed', 'is_active' => '1']]);
$s = db()->prepare('SELECT name FROM customers WHERE id = ?');
$s->execute([$newId]);
T::eq($name . ' renamed', $s->fetchColumn(), 'so the creator can manage the customer they made');
$aud = db()->prepare("SELECT message FROM audit_log WHERE action = 'customer.create' AND object_id = ? ORDER BY id DESC LIMIT 1");
$aud->execute([(string)$newId]);
T::ok(str_contains((string)$aud->fetchColumn(), 'creator\'s customer scope'), 'the audit entry says the scope was extended');

$freeTech = dsec_user('technician');
$r = call_endpoint('customers.php', ['session' => $freeTech, 'post' => ['csrf' => $csrf, 'add_customer' => '1', 'name' => $tag . ' by unrestricted', 'is_active' => '1']]);
$s = db()->prepare('SELECT id FROM customers WHERE name = ?');
$s->execute([$tag . ' by unrestricted']);
if ($id = (int)$s->fetchColumn()) { $made['customers'][] = $id; }
$c = db()->prepare('SELECT COUNT(*) FROM user_customer_scopes WHERE user_id = ?');
$c->execute([$freeTech['user_id']]);
T::ok($id > 0 && (int)$c->fetchColumn() === 0, 'an unrestricted technician stays unrestricted (no scope row that would narrow them)');
$r = call_endpoint('customers.php', ['session' => $admin, 'post' => ['csrf' => $csrf, 'add_customer' => '1', 'name' => $tag . ' by admin', 'is_active' => '1']]);
$s->execute([$tag . ' by admin']);
if ($id = (int)$s->fetchColumn()) { $made['customers'][] = $id; }
$c->execute([$admin['user_id']]);
T::ok($id > 0 && (int)$c->fetchColumn() === 0, 'an administrator gets no scope row');

// ---------------------------------------------------------------------------------------------------------------------
T::group('5. Documentation pages: HTML from Markdown is filtered');

$key = 'dsec_' . preg_replace('/[^a-z]/', '', strtolower(bin2hex(random_bytes(4)))) . 'page';
$made['docs'][] = $key;
$md = "# Title\n\nping <target> host\n\n<div class=\"doc-note\" onmouseover=\"__dsec_h1__()\">note <a href=\"javascript:__dsec_h2__()\">j</a> "
    . "<a href=\"https://example.org/x\" target=\"_blank\">ext</a></div>\n\n<script>__dsec_h3__()</script>\n<img src=\"/assets/img/x.png\" onerror=\"__dsec_h4__()\" alt=\"a\">\n"
    . "<iframe src=\"https://example.org/\"></iframe><svg onload=\"__dsec_h5__()\"></svg>\n\n[md link](javascript:__dsec_h6__)\n\n<p style=\"background:url(//example.org/x)\">s</p>\n\n**bold**";
db()->prepare("INSERT INTO documentation_pages (page_key, title, content, category, display_order, updated_by) VALUES (?, 'DSEC', ?, 'general', 99, 'test')")
    ->execute([$key, $md]);
$r = call_endpoint('doc_viewer.php', ['method' => 'GET', 'session' => $admin, 'get' => ['page' => $key]]);
$doc = $r['body'];
T::ok(str_contains($doc, '<h1>Title</h1>') && str_contains($doc, '<strong>bold</strong>') && str_contains($doc, '<div class="doc-note">'),
    'Markdown and the allowed HTML (classes) still render');
T::ok(!preg_match('/__dsec_h[1-6]__/', $doc), 'no injected handler, javascript: URL, script, frame or SVG survives');
T::ok(!str_contains($doc, '<iframe') && !str_contains($doc, 'url(//example.org'), 'frames and CSS that loads a URL are removed');
T::ok(str_contains($doc, 'href="https://example.org/x" target="_blank" rel="noopener noreferrer"'), 'an external link keeps its target with noopener');
T::ok(str_contains($doc, 'ping &lt;target&gt; host'), 'a placeholder written as <target> is shown as text');
require_once TEST_ROOT . '/inc/documentation_helper.php';
ob_start();
renderDocumentationPage($key);
$rendered = (string)ob_get_clean();
T::ok(str_contains($rendered, '<div class="doc-note">') && !preg_match('/__dsec_h[1-6]__/', $rendered), 'renderDocumentationPage() filters the same way');

// ---------------------------------------------------------------------------------------------------------------------
T::group('6. Content-Security-Policy: nonce instead of unsafe-inline (pages still on inline handlers listed)');

T::ok(is_file(TEST_ROOT . '/inc/csp.php'), 'inc/csp.php builds the policy');
if (is_file(TEST_ROOT . '/inc/csp.php')) {
require_once TEST_ROOT . '/inc/csp.php';
[$strict, $none] = csp_policies(false);
[$legacyEnf, $legacyRo] = csp_policies(true);
preg_match("/script-src ([^;]*);/", $strict, $m);
T::ok($none === null && isset($m[1]) && !str_contains($m[1], 'unsafe-inline') && preg_match("/'nonce-[A-Za-z0-9+\/]{24}'/", $m[1]) === 1,
    'a converted page is sent script-src with a per-request nonce and without unsafe-inline');
T::ok(str_contains($legacyEnf, "script-src 'self' 'unsafe-inline'") && $legacyRo === $strict, 'a listed page keeps unsafe-inline and gets the strict policy as report-only');
T::ok(str_contains($strict, "object-src 'none'") && str_contains($strict, "base-uri 'self'"), 'object-src and base-uri are locked down too');
$GLOBALS['OPNMGR_CSP_NONCE'] = null;
$n1 = csp_nonce();
T::ok($n1 === csp_nonce() && strlen(base64_decode($n1, true) ?: '') === 18, 'one nonce per request, 18 random bytes');
// Any listed page serves as the example (the list shrinks as pages are converted; firewalls.php was the example before).
$legacyExample = CSP_INLINE_LEGACY_PAGES[0] ?? null;
T::ok(($legacyExample === null || (csp_page_is_legacy('/' . $legacyExample) && csp_page_is_legacy('/var/www/opnsense/' . $legacyExample)))
    && !csp_page_is_legacy('/dashboard.php') && !csp_page_is_legacy('/firewalls.php'),
    'pages are matched by script path');
$hdr = (string)file_get_contents(TEST_ROOT . '/inc/header.php');
T::ok(str_contains($hdr, 'csp_policies(csp_page_is_legacy()') && !str_contains($hdr, "script-src 'self' 'unsafe-inline'")
    && !str_contains($hdr, "script-src \\'self\\' \\'unsafe-inline\\'"), 'inc/header.php sends the policy from inc/csp.php (no hard-coded unsafe-inline)');

// The legacy list must be exactly the pages whose source still needs inline script: derived here from the code.
// An inline handler attribute (onclick=...), a javascript: URL, or a lower-case <script> tag that is neither external,
// nonced nor a JSON data block. (Upper-case <<SCRIPT is a shell here-document in inc/security/emergency.php.)
$needsInline = fn(string $src): bool => preg_match('/\son[a-z]+\s*=\s*\\\\?["\']|href=\\\\?["\']javascript:|location\.href\s*=\s*["\']javascript:/i', $src) === 1
    || preg_match('/<script(?=[\s>])(?![^>]*\bsrc=)(?![^>]*\bnonce=)(?![^>]*type="application\/json")[^>]*>/', $src) === 1;
$legacyIncludes = [];
foreach (glob(TEST_ROOT . '/inc/{,*/}*.php', GLOB_BRACE) as $f) {
    $relInc = substr($f, strlen(TEST_ROOT . '/inc/'));
    // Not page output: the CSP and documentation helpers name the constructs; the report renderer documents their absence.
    if (!in_array($relInc, ['csp.php', 'documentation_helper.php', 'reports/render.php'], true) && $needsInline((string)file_get_contents($f))) {
        $legacyIncludes[] = $relInc;
    }
}
$pages = [];
$derived = [];
$it = new RecursiveIteratorIterator(new RecursiveDirectoryIterator(TEST_ROOT, FilesystemIterator::SKIP_DOTS));
foreach ($it as $f) {
    $rel = substr($f->getPathname(), strlen(TEST_ROOT) + 1);
    if (!str_ends_with($rel, '.php') || preg_match('#^(vendor|tests|inc|lib|node_modules|\.[^/]+|scripts|cron|database|agent|plugin|connect|packages|downloads|api|ajax)/#', $rel)) {
        continue;
    }
    $src = (string)file_get_contents($f->getPathname());
    if (!str_contains($src, "inc/header.php")) {
        continue;
    }
    $pages[] = $rel;
    $hit = $needsInline($src);
    foreach ($legacyIncludes as $inc) {
        $hit = $hit || preg_match('#/inc/' . preg_quote($inc, '#') . '[\'"]#', $src) === 1;
    }
    if ($hit) {
        $derived[] = $rel;
    }
}
sort($derived);
$listed = CSP_INLINE_LEGACY_PAGES;
sort($listed);
T::ok($derived === $listed, 'CSP_INLINE_LEGACY_PAGES equals the pages whose source (or a shared include) still has inline handlers, javascript: URLs '
    . 'or unnonced inline scripts' . ($derived === $listed ? '' : ' (missing: ' . implode(', ', array_diff($derived, $listed)) . '; no longer needed: '
    . implode(', ', array_diff($listed, $derived)) . ')'));
T::ok(count($pages) - count($listed) >= 60, sprintf('%d of %d application pages are on the strict policy', count($pages) - count($listed), count($pages)));

// A page that defines the same script function twice runs only the last one (settings.php's killTunnel sent an SSH PID
// as a session id that way). PHP functions cannot repeat, so a repeated name in a page's source is a script function.
$dupFns = [];
foreach ($pages as $p) {
    preg_match_all('/^\s*(?:async\s+)?function\s+([A-Za-z_$][\w$]*)\s*\(/m', (string)file_get_contents(TEST_ROOT . '/' . $p), $fm);
    foreach (array_count_values($fm[1]) as $fn => $n) {
        if ($n > 1) {
            $dupFns[] = "{$p}: {$fn}() x{$n}";
        }
    }
}
T::ok(!$dupFns, 'no page defines the same script function twice' . ($dupFns ? ': ' . implode('; ', $dupFns) : ''));

// Render every strict page as an administrator: every inline script carries the request's nonce, no handler attribute.
$strictPages = array_values(array_diff($pages, $listed));
sort($strictPages);
$badPages = [];
$rendered = 0;
// What is wrong with a rendered page under the strict policy ('' when nothing).
$cspProblem = function (string $body): string {
    preg_match_all('/<script\b([^>]*)>/i', $body, $tags);
    $nonces = [];
    $problem = '';
    foreach ($tags[1] as $attrs) {
        if (preg_match('/\bsrc=/', $attrs) || str_contains($attrs, 'application/json')) {
            continue;
        }
        if (!preg_match('/\bnonce="([^"]+)"/', $attrs, $nm)) {
            $problem = 'inline script without nonce';
            break;
        }
        $nonces[$nm[1]] = true;
    }
    if ($problem === '' && count($nonces) > 1) {
        $problem = 'more than one nonce';
    }
    if ($problem === '' && preg_match('/<[a-z][^>]*\son[a-z]+\s*=/i', $body, $hm)) {
        $problem = 'handler attribute: ' . substr($hm[0], 0, 80);
    }
    if ($problem === '' && preg_match('/href\s*=\s*["\']\s*javascript:/i', $body)) {
        $problem = 'javascript: URL';
    }
    return $problem;
};
foreach ($strictPages as $p) {
    if (str_starts_with($p, 'development/')) {
        continue;
    }
    $r = call_endpoint($p, ['method' => 'GET', 'session' => $admin]);
    if (!str_contains($r['body'], '<html')) {
        continue;   // redirected or refused without a page
    }
    $rendered++;
    $problem = $cspProblem($r['body']);
    if ($problem !== '') {
        $badPages[] = "{$p} ({$problem})";
    }
}
T::ok($rendered >= 50 && !$badPages, "{$rendered} strict pages rendered: every inline script has the nonce, no inline handler or javascript: URL"
    . ($badPages ? ': ' . implode('; ', $badPages) : ''));

// The standalone pages render their own shell (no inc/header.php) and send the strict policy with csp_send_strict().
// Each is rendered in a state that shows its page; the runner reports the policy the page sent (capture_csp).
db()->prepare("INSERT INTO firewalls (hostname, ip_address, hardware_id, status) VALUES (?, '192.0.2.43', ?, 'online')")
    ->execute(["{$tag}-csp.example.com", md5($tag . 'csp')]);
$cspFw = $made['firewalls'][] = (int)db()->lastInsertId();
// The per-firewall pages redirect without a firewall, so the loop above never sees them: render them with one.
$fwPages = ['firewall_details.php' => ['id' => $cspFw], 'firewall_view.php' => ['id' => $cspFw],
            'firewall_connect.php' => ['id' => $cspFw], 'add_firewall_page.php' => ['firewall' => $cspFw]];
$fwBad = [];
foreach ($fwPages as $p => $get) {
    $r = call_endpoint($p, ['method' => 'GET', 'session' => $admin, 'get' => $get]);
    $problem = str_contains($r['body'], '<html') ? $cspProblem($r['body']) : 'no page rendered';
    if ($problem !== '') {
        $fwBad[] = "{$p} ({$problem})";
    }
}
T::ok(!$fwBad, count($fwPages) . ' per-firewall pages rendered with a firewall: nonced scripts only, no inline handler or javascript: URL'
    . ($fwBad ? ': ' . implode('; ', $fwBad) : ''));
$pending2fa = ['pending_2fa_user_id' => $admin['user_id'], 'pending_2fa_started' => time(), 'pending_2fa_ip' => '203.0.113.10',
               'csrf_token' => $csrf, 'created_at' => time(), 'initiated' => true, 'user_agent' => ''];
$standalone = [
    'login.php'                   => ['method' => 'GET'],
    'verify2fa.php'               => ['method' => 'GET', 'session' => $pending2fa],
    'monitor.php'                 => ['method' => 'GET', 'session' => $admin],
    'firewall_proxy_ondemand.php' => ['method' => 'GET', 'session' => $admin, 'get' => ['id' => (string)$cspFw]],
    'admin/reset_agent.php'       => ['method' => 'GET', 'session' => $admin],
];
foreach ($standalone as $p => $opt) {
    $r = call_endpoint($p, $opt + ['capture_csp' => true]);
    $policy = is_string($r['csp']) ? $r['csp'] : '';
    preg_match("/script-src ([^;]*);/", $policy, $sm);
    $hdrNonce = preg_match("/'nonce-([A-Za-z0-9+\/=]+)'/", $sm[1] ?? '', $nm) ? $nm[1] : '';
    preg_match_all('/<script\b([^>]*)>/i', $r['body'], $tags);
    $inline = 0;
    $problem = '';
    foreach ($tags[1] as $attrs) {
        if (preg_match('/\bsrc=/', $attrs) || str_contains($attrs, 'application/json')) {
            continue;
        }
        $inline++;
        if (!preg_match('/\bnonce="([^"]+)"/', $attrs, $am) || $am[1] !== $hdrNonce) {
            $problem = 'an inline script without the policy\'s nonce';
        }
    }
    if (preg_match('/<[a-z][^>]*\son[a-z]+\s*=/i', $r['body'], $hm)) {
        $problem = 'handler attribute: ' . substr($hm[0], 0, 80);
    } elseif (preg_match('/href\s*=\s*["\']\s*javascript:/i', $r['body'])) {
        $problem = 'javascript: URL';
    } elseif (str_contains($r['body'], 'data-confirm') && !str_contains($r['body'], '/assets/js/confirm.js')) {
        $problem = 'data-confirm without confirm.js: the action would run without asking';
    }
    T::ok($r['status'] === 200 && str_contains($r['body'], '<html') && $inline >= 1 && $hdrNonce !== ''
        && !str_contains($sm[1] ?? 'unsafe-inline', 'unsafe-inline') && str_contains($policy, "object-src 'none'") && $problem === '',
        "{$p} sends the strict policy (script-src with the request's nonce, no unsafe-inline) and its {$inline} inline script(s) carry that nonce"
        . ($problem !== '' ? " ({$problem})" : '') . ($r['status'] !== 200 ? " (status {$r['status']})" : ''));
}

}

// ---------------------------------------------------------------------------------------------------------------------
T::group('7. cron/report_run.php exits non-zero when a job fails');

db()->prepare("INSERT INTO report_jobs (dedupe_source, report_type, params, status, attempts, max_attempts, next_attempt_at, requested_by)
               VALUES (?, 'fleet', 'not json', 'queued', 0, 1, NOW() - INTERVAL 1 MINUTE, 'dsec-test')")->execute([hash('sha256', $tag)]);
$jobId = $made['jobs'][] = (int)db()->lastInsertId();
job_reset_task('report_run');
$r = job_run('cron/report_run.php');
$st = db()->prepare('SELECT status FROM report_jobs WHERE id = ?');
$st->execute([$jobId]);
T::eq('failed', $st->fetchColumn(), 'the job failed permanently');
T::eq(1, $r['code'], 'the run exits 1 (it exited 0)');
$t = job_task('report_run');
T::ok(($t['last_status'] ?? '') === 'failed' && str_contains((string)$t['last_message'], 'failed=1'), 'and is recorded as failed with the summary');
$r = job_run('cron/report_run.php');
T::ok($r['code'] === 0 && (job_task('report_run')['last_status'] ?? '') === 'ok', 'a run with nothing failing exits 0 and is recorded ok');

// ---------------------------------------------------------------------------------------------------------------------
T::group('8. check_backup_health: a failed upload in the same second as the last success counts');

$store = "{$tmp}/store";
mkdir($store, 0700, true);
dsec_setting('backup_storage_path', $store);
db()->prepare("INSERT INTO firewalls (hostname, ip_address, hardware_id, status) VALUES (?, '192.0.2.41', ?, 'online')")
    ->execute(["{$tag}-bk.example.com", md5($tag . 'bk')]);
$bkFw = $made['firewalls'][] = (int)db()->lastInsertId();
file_put_contents("{$store}/ok.xml", '<opnsense/>');
$stamp = db()->query('SELECT NOW() + INTERVAL 1 DAY')->fetchColumn();   // newer than any other row in the table
db()->prepare('INSERT INTO backups (firewall_id, backup_file, storage_path, created_at) VALUES (?, ?, ?, ?)')->execute([$bkFw, 'ok.xml', "{$store}/ok.xml", $stamp]);
db()->prepare('INSERT INTO backups (firewall_id, backup_file, storage_path, created_at) VALUES (?, ?, NULL, ?)')->execute([$bkFw, 'lost.xml', $stamp]);
$r = job_run('scripts/check_backup_health.php', ['--json']);
$j = json_decode($r['out'], true) ?: [];
T::eq(1, $j['rows_without_file_7d'] ?? null, 'a row without a file written in the same second after the last success is "failing now" (was 0)');
db()->prepare('DELETE FROM backups WHERE firewall_id = ?')->execute([$bkFw]);
db()->prepare('INSERT INTO backups (firewall_id, backup_file, storage_path, created_at) VALUES (?, ?, NULL, ?)')->execute([$bkFw, 'lost.xml', $stamp]);
db()->prepare('INSERT INTO backups (firewall_id, backup_file, storage_path, created_at) VALUES (?, ?, ?, ?)')->execute([$bkFw, 'ok.xml', "{$store}/ok.xml", $stamp]);
$r = job_run('scripts/check_backup_health.php', ['--json']);
$j = json_decode($r['out'], true) ?: [];
T::eq(0, $j['rows_without_file_7d'] ?? null, 'one written before the success in that second is history, not a current failure');

// ---------------------------------------------------------------------------------------------------------------------
T::group('9. Retention for event tables and fewer check-in log lines');

db()->prepare("INSERT INTO firewalls (hostname, ip_address, hardware_id, status) VALUES (?, '192.0.2.42', ?, 'online')")
    ->execute(["{$tag}-ev.example.com", md5($tag . 'ev')]);
$evFw = $made['firewalls'][] = (int)db()->lastInsertId();
$gw = db()->prepare('INSERT INTO firewall_gateway_events (firewall_id, gateway_name, from_status, to_status, occurred_at) VALUES (?, ?, ?, ?, NOW() - INTERVAL ? DAY)');
foreach ([['WAN_GW', 500], ['WAN_GW', 450], ['WAN_GW', 10], ['OLD_GW', 600], ['OLD_GW', 400]] as [$g, $age]) {
    $gw->execute([$evFw, $g, 'online', 'down', $age]);
}
$vpn = db()->prepare('INSERT INTO firewall_vpn_events (firewall_id, vpn_type, name, from_status, to_status, occurred_at) VALUES (?, ?, ?, ?, ?, NOW() - INTERVAL ? DAY)');
foreach ([['wireguard', 'wg0', 700], ['wireguard', 'wg0', 3], ['ipsec', 'con1', 800], ['ipsec', 'con1', 790]] as [$t, $n, $age]) {
    $vpn->execute([$evFw, $t, $n, 'up', 'down', $age]);
}
db()->prepare("INSERT INTO system_logs (level, category, message, firewall_id, timestamp) VALUES ('INFO', 'agent', 'old line', ?, NOW() - INTERVAL 400 DAY)")->execute([$evFw]);
dsec_setting('event_retention_days', null);
dsec_setting('log_retention_days', null);
$ages = function (string $table, string $col) use ($evFw): array {
    $s = db()->prepare("SELECT {$col}, DATEDIFF(NOW(), occurred_at) d FROM {$table} WHERE firewall_id = ? ORDER BY {$col}, occurred_at");
    $s->execute([$evFw]);
    return array_map(fn($r) => $r[$col] . ':' . $r['d'], $s->fetchAll(PDO::FETCH_ASSOC));
};
$r = job_run('cron/prune_telemetry.php');
T::ok($r['code'] === 0 && count($ages('firewall_gateway_events', 'gateway_name')) === 5, 'report mode deletes nothing');
T::ok(str_contains($r['out'], 'firewall_gateway_events') && str_contains($r['out'], 'Event retention: 365 days'), 'and lists the event tables with the default 365 days');
$r = job_run('cron/prune_telemetry.php', ['--apply']);
T::eq(0, $r['code'], '--apply succeeds');
T::eq(['OLD_GW:400', 'WAN_GW:10'], $ages('firewall_gateway_events', 'gateway_name'),
    'gateway events older than the retention are deleted, except the newest of each gateway (OLD_GW keeps its last state)');
T::eq(['con1:790', 'wg0:3'], $ages('firewall_vpn_events', 'name'), 'VPN events likewise, per tunnel');
$c = db()->prepare("SELECT COUNT(*) FROM system_logs WHERE firewall_id = ? AND message = 'old line'");
$c->execute([$evFw]);
T::eq(0, (int)$c->fetchColumn(), 'system_logs older than the log retention are deleted');
$r = job_run('cron/prune_telemetry.php', ['--apply', '--event-days=3']);
T::eq(2, $r['code'], '--event-days below 7 is refused');
dsec_setting('event_retention_days', '1');
$r = job_run('cron/prune_telemetry.php');
T::ok(str_contains($r['out'], 'Event retention: 365 days'), 'a setting below 7 days falls back to the default');
$deploy = (string)file_get_contents(TEST_ROOT . '/deploy/opnmanager.cron');
T::ok((bool)preg_match('#^\S+ \S+ \* \* \*\s+www-data\s+php /var/www/opnsense/cron/prune_telemetry\.php --apply#m', $deploy), 'the deploy crontab runs the prune daily with --apply');

// Check-in log lines through the real endpoint.
$hw = md5($tag . 'ci');
$key = opnmgr_random_secret(32);
$secret = opnmgr_random_secret(32);
db()->prepare('INSERT INTO firewalls (hostname, hardware_id, ip_address, agent_api_key, agent_api_secret, api_key_confirmed, api_key_issued_at, status)
               VALUES (?,?,?,?,?,1,NOW(),"online")')->execute(["{$tag}-ci", $hw, '198.51.100.19', opnmgr_encrypt($key), opnmgr_encrypt($secret)]);
$ciFw = $made['firewalls'][] = (int)db()->lastInsertId();
$checkin = function (string $version) use ($hw, $key, $secret) {
    $body = json_encode(['hardware_id' => $hw, 'agent_version' => $version, 'opnsense_version' => '25.7', 'uptime' => '1 day', 'wan_ip' => '198.51.100.19']);
    $ts = (string)time();
    $nonce = bin2hex(random_bytes(12));
    $sig = hash_hmac('sha256', implode("\n", ['POST', '/agent_checkin.php', $ts, $nonce, hash('sha256', $body)]), $secret);
    return call_endpoint('agent_checkin.php', ['body' => $body, 'headers' => ['X-OPNMGR-API-Key' => $key, 'X-OPNMGR-Timestamp' => $ts,
        'X-OPNMGR-Nonce' => $nonce, 'X-OPNMGR-Signature' => $sig]]);
};
$lines = function () use ($ciFw): int {
    $s = db()->prepare("SELECT COUNT(*) FROM system_logs WHERE firewall_id = ? AND message LIKE 'Agent checkin:%'");
    $s->execute([$ciFw]);
    return (int)$s->fetchColumn();
};
if (time() % 3600 > 3570) {
    sleep(35);   // keep the check-ins below inside one clock hour
}
$r1 = $checkin('1.9.3');
T::ok(($r1['json']['success'] ?? false) === true && $lines() === 1, 'the first check-in is logged'
    . (($r1['json']['success'] ?? false) === true ? '' : ': ' . substr($r1['body'] . ' | ' . $r1['stderr'] . ' | ' . $r1['status'], 0, 600)));
$checkin('1.9.3');
$checkin('1.9.3');
T::eq(1, $lines(), 'repeated check-ins in the same hour with nothing changed are not (one row per check-in before)');
$checkin('1.9.4');
T::eq(2, $lines(), 'a new agent version is logged');
db()->prepare('UPDATE firewalls SET last_checkin = NOW() - INTERVAL 2 HOUR WHERE id = ?')->execute([$ciFw]);
$checkin('1.9.4');
T::eq(3, $lines(), 'the first check-in of a new hour is logged (a sampled heartbeat)');
db()->prepare("UPDATE firewalls SET status = 'offline' WHERE id = ?")->execute([$ciFw]);
$checkin('1.9.4');
T::eq(4, $lines(), 'a firewall coming back from offline is logged');

exit(T::summary());
