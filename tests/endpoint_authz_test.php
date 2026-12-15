<?php
/**
 * Every endpoint that reads or changes managed data must decide who is asking.
 *
 * api/manage_ssh_keys.php gated on check_authentication(), a function defined
 * nowhere, so the expression was always false. That broke in both directions at
 * once: POST failed closed and had never worked, while GET was not gated at all
 * and returned SSH key fingerprints, types, bit sizes and timestamps for any
 * firewall id to an unauthenticated caller. api/updates/download.php took an
 * instance_id it never validated and returned files and SQL to apply.
 *
 * Agent endpoints authenticate differently - a hardware id and api key in the
 * payload, not a session - so they satisfy this by their own means.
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
exec('cd ' . escapeshellarg($root) . ' && git ls-files "api/*.php" 2>/dev/null', $endpoints, $status);
check('api endpoints were listed', $status === 0 && count($endpoints) > 50,
    'got ' . count($endpoints));

// A session check, the RBAC helper, or an agent credential.
// A direct $_SESSION['user_id'] test is the older idiom and is still a real
// check; several endpoints use it rather than the helpers.
$session = '/\b(requireLogin|requireAdmin|require_permission|isLoggedIn)\b'
         . '|\$_SESSION\s*\[\s*[\'"]user_id[\'"]\s*\]/';
// authenticateAgentRequest() is the agent entry point; enrolment is gated by a
// single-use token rather than a session, by design.
// Enrolment is gated by a single-use token checked against enrollment_tokens
// with an expiry, rather than by a session - that is the point of enrolment.
$agent   = '/\b(authenticateAgentRequest|agent_verify_signature|verify_agent'
         . '|agent_authenticate|validate_agent)\b'
         . '|FROM\s+enrollment_tokens'
         // 3.79: the single-use claim lives in inc/enrollment_script.php.
         . '|enrollment_token_claim|enrollment_token_state/i';
$touches = '/\b(INSERT\s+INTO|UPDATE\s+\w|DELETE\s+FROM|db\(\)->(?:query|prepare)|queue_firewall_command|queue_command)\b/i';

$unguarded = [];
$examined  = 0;

foreach ($endpoints as $rel) {
    $path = $root . '/' . $rel;
    if (!is_file($path)) { continue; }

    $src  = (string) file_get_contents($path);
    // Comments must not count as a check - the files describe these bugs.
    $code = preg_replace(['~//[^\n]*~', '~/\*.*?\*/~s'], '', $src);

    if (!preg_match($touches, $code)) { continue; }   // touches no data
    $examined++;

    if (preg_match($session, $code) || preg_match($agent, $code)) { continue; }
    $unguarded[] = $rel;
}

// Guard against the guard being vacuous.
check('endpoints touching data were found', $examined > 30, "{$examined} examined");

sort($unguarded);
check('every data-touching endpoint authenticates its caller',
    $unguarded === [],
    implode("\n      ", $unguarded));

// ---------------------------------------------------------------------------
// The two that were actually open, pinned by name.
// ---------------------------------------------------------------------------

$ssh = (string) @file_get_contents($root . '/api/manage_ssh_keys.php');
if ($ssh !== '') {
    $code = preg_replace(['~//[^\n]*~', '~/\*.*?\*/~s'], '', $ssh);
    check('manage_ssh_keys.php no longer gates on check_authentication()',
        strpos($code, 'check_authentication(') === false,
        'it is defined nowhere, so the expression was always false');
    check('reading key metadata requires firewall.view',
        strpos($code, "require_permission('firewall.view')") !== false,
        'this returned SSH fingerprints to anyone who could reach the server');
    check('changing a key requires firewall.manage',
        strpos($code, "require_permission('firewall.manage')") !== false);
}

$dl = (string) @file_get_contents($root . '/api/updates/download.php');
if ($dl !== '') {
    $code = preg_replace(['~//[^\n]*~', '~/\*.*?\*/~s'], '', $dl);
    check('updates/download.php requires authorisation',
        strpos($code, 'require_permission(') !== false,
        'it returned files and SQL to apply, to anyone, on an unvalidated instance_id');
}

// ---------------------------------------------------------------------------
// Anything a browser session can be made to submit needs a CSRF token.
// ---------------------------------------------------------------------------
//
// twofactor_setup.php accepted disable_2fa with no token, so an operator who
// loaded an attacker's page had their second factor stripped from a form they
// never saw. alerts.php accepted new notification settings the same way -
// redirecting alerts elsewhere, or switching them off, was one cross-site
// request. api/request_queue.php accepted an arbitrary method, path, headers
// and body to proxy at a managed firewall.

exec('cd ' . escapeshellarg($root) . ' && git ls-files --cached --others --exclude-standard "api/*.php" "*.php" 2>/dev/null', $all, $st);

$writes  = '/\b(INSERT\s+INTO|UPDATE\s+\w+\s+SET|DELETE\s+FROM|queue_firewall_command|queue_command)\b/i';
// agent_reset_request_authorized() (inc/agent_auth.php) calls csrf_verify().
$csrfRe  = '/\b(csrf_verify|check_csrf|verify_csrf|agent_reset_request_authorized)\b/';
$machine = '/\b(authenticateAgentRequest|agent_verify_signature|validate_agent)\b|FROM\s+enrollment_tokens/i';
$browser = '/\b(requireLogin|requireAdmin|require_permission|isLoggedIn)\b'
         . '|\$_SESSION\s*\[\s*[\'"]user_id[\'"]\s*\]/';

$noCsrf = [];
$csrfExamined = 0;

foreach ($all as $rel) {
    $path = $root . '/' . $rel;
    if (!is_file($path)) { continue; }
    if (preg_match('#^(inc/|tests/|scripts/|cron/|plugin/|development/)#', $rel)) { continue; }

    $src  = (string) file_get_contents($path);
    $code = preg_replace(['~//[^\n]*~', '~/\*.*?\*/~s'], '', $src);

    if (!preg_match($writes, $code)) { continue; }
    if (preg_match($machine, $code)) { continue; }   // no browser, no cookie
    if (!preg_match($browser, $code)) { continue; }  // covered by the authz check above
    if (strpos($code, '$_POST') === false && strpos($code, 'php://input') === false) { continue; }

    $csrfExamined++;
    if (!preg_match($csrfRe, $code)) { $noCsrf[] = $rel; }
}

check('browser-driven writers were found', $csrfExamined > 30, "{$csrfExamined} examined");

sort($noCsrf);
check('every browser-driven writer verifies a CSRF token', $noCsrf === [],
    implode("\n      ", $noCsrf));

// ---------------------------------------------------------------------------
// A CSRF check that only runs for POST does not protect an action chosen by
// the query string: a cross-site GET (a link, an <img>) carries the
// SameSite=Lax session cookie. api/tunnel_reset.php?action=reset_all ran that
// way until the 2026-12-15b review. Files listed here check the method again
// inside every writing action.
// ---------------------------------------------------------------------------
$postOnlyCsrfOk = [
    'api/geoip_api.php' => 'add, toggle and delete each refuse anything but POST before writing',
];
$postOnlyCsrf = [];
foreach ($all as $rel) {
    if (preg_match('#^(inc/|tests/|scripts/|cron/|plugin/|development/|vendor/)#', $rel) || !is_file($root . '/' . $rel)) { continue; }
    $code = preg_replace(['~//[^\n]*~', '~/\*.*?\*/~s'], '', (string)file_get_contents($root . '/' . $rel));
    if (!preg_match('/\$_(GET|REQUEST)\s*\[\s*[\'"]action[\'"]\s*\]/', $code) || !preg_match($writes, $code . (preg_match('/\b(exec|shell_exec)\s*\(/', $code) ? ' DELETE FROM x' : ''))) { continue; }
    if (preg_match('/if\s*\(\s*\$_SERVER\s*\[\s*[\'"]REQUEST_METHOD[\'"]\s*\]\s*===?\s*[\'"]POST[\'"]\s*\)\s*\{\s*(\$\w+\s*=[^;]*;\s*)?if\s*\(\s*!\s*csrf_verify/', $code)
        && !isset($postOnlyCsrfOk[$rel])) {
        $postOnlyCsrf[] = $rel;
    }
}
check('no action chosen by the query string is CSRF-checked only on POST', $postOnlyCsrf === [], implode("\n      ", $postOnlyCsrf));
$tr = preg_replace(['~//[^\n]*~', '~/\*.*?\*/~s'], '', (string)@file_get_contents($root . '/api/tunnel_reset.php'));
check('api/tunnel_reset.php checks its token for every action but status, whatever the method',
    str_contains($tr, "if (\$action !== 'status')") && !preg_match('/if\s*\(\s*\$_SERVER\s*\[\s*[\'"]REQUEST_METHOD[\'"]\s*\]\s*===\s*[\'"]POST[\'"]\s*\)\s*\{\s*if\s*\(\s*!\s*csrf_verify/', $tr));

// ---------------------------------------------------------------------------
// Customer scope: a page or endpoint used by signed-in staff that reads
// firewall rows must apply the user's customer scope (inc/scope.php), be for
// administrators only (they are unrestricted), or be listed here with the
// reason. api/tunnel_status.php, api/get_update_status.php and
// api/health_monitor.php listed every customer's firewalls to any role until
// the 2026-12-15b review.
// ---------------------------------------------------------------------------
require_once $root . '/inc/permissions.php';
$fleetReadOk = [
    'about.php'                              => 'fleet totals only, no customer data',
    'features.php'                           => 'fleet totals only, no customer data',
    'doc_viewer.php'                         => 'fleet totals only, no customer data',
    'generate_pdf.php'                       => 'fleet totals only, no customer data',
    'api/system_info.php'                    => 'fleet totals only, no customer data',
    'api/create_firewall_for_enrollment.php' => 'isAdmin() gate: administrators are unrestricted',
    'customers.php'                          => 'customers_scope_allows() on every customer and site',
    'security_center.php'                    => 'rows come from exposure_fleet(), which applies scope_sql()',
    'vpn_diagnostics.php'                    => 'rows limited to vpn_allowed_firewall_ids()',
];
$matrix = opnmgr_permission_matrix();
$unscopedReads = [];
$readersExamined = 0;
foreach ($all as $rel) {
    if (preg_match('#^(inc/|tests/|scripts/|cron/|plugin/|development/|vendor/|database/|src/|lib/|agent/)#', $rel) || !is_file($root . '/' . $rel)) { continue; }
    $code = preg_replace(['~//[^\n]*~', '~/\*.*?\*/~s'], '', (string)file_get_contents($root . '/' . $rel));
    if (!preg_match('/\b(FROM|JOIN)\s+firewalls\b/i', $code)) { continue; }
    if (preg_match($machine, $code) || preg_match('/PHP_SAPI|opnmgr_block_direct_web_access|cli_guard/', $code)) { continue; }
    if (!preg_match($browser, $code)) { continue; }
    $readersExamined++;
    if (preg_match('/\b(scope_sql|integration_scope_sql|require_firewall_scope|scope_firewall_denied|scope_can_firewall|scope_can_customer|scope_customer_ids)\s*\(/', $code)) { continue; }
    if (preg_match('/\brequireAdmin\s*\(\s*\)/', $code)) { continue; }
    if (preg_match_all('/require_permission\(\s*[\'"]([a-z_.]+)[\'"]/', $code, $caps) && $caps[1]
        && !array_filter($caps[1], fn($c) => ($matrix[$c] ?? []) !== ['admin'])) { continue; }   // administrator-only capabilities
    if (isset($fleetReadOk[$rel])) { continue; }
    $unscopedReads[] = $rel;
}
check('staff pages reading firewalls were found', $readersExamined > 60, "{$readersExamined} examined");
sort($unscopedReads);
check('every staff page that reads firewall rows applies customer scope', $unscopedReads === [], implode("\n      ", $unscopedReads));

echo "\n{$passed} passed, {$failed} failed\n";
exit($failed === 0 ? 0 : 1);
