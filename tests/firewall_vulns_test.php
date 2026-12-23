<?php
/**
 * Vulnerable packages (roadmap secmon.firewall_cve, migration 0067, agent 1.9.4).
 *
 * Agent side: health_collect.py's pkg audit parsers (--raw=json and the plain-text fallback) on synthetic output shaped
 * after FreeBSD pkg's src/audit.c (no production firewall runs 1.9.4 yet), and the detached refresher end to end with
 * a fake pkg: the audit runs in the background, a failed audit keeps the previous one and backs off.
 * Manager side: ingestion through the real, signed check-in endpoint; malformed, missing and oversized reports;
 * hostile strings; the dashboard widget, its customer scope; the details page and the Security Center; the opt-in
 * alert condition.
 *
 *   tests/lib/make_test_db.sh opnsense_fw_test_vulns && DB_NAME=opnsense_fw_test_vulns php tests/firewall_vulns_test.php
 */
require_once __DIR__ . '/bootstrap.php';
require_once TEST_ROOT . '/inc/bootstrap_agent.php';
require_once TEST_ROOT . '/inc/crypto.php';
require_once TEST_ROOT . '/inc/auth.php';
require_once TEST_ROOT . '/inc/permissions.php';
require_once TEST_ROOT . '/inc/firewall_health.php';
require_once TEST_ROOT . '/inc/firewall_vulns.php';
require_once TEST_ROOT . '/inc/alerting.php';
require_once TEST_ROOT . '/inc/alert_policy.php';
require_once TEST_ROOT . '/inc/dashboard/data.php';

if (strpos((string)db()->query('SELECT DATABASE()')->fetchColumn(), 'opnsense_fw_test') !== 0) {
    fwrite(STDERR, "Refusing: not connected to a test database\n");
    exit(2);
}

$TMP = sys_get_temp_dir() . '/opnmgr-vulns-' . getmypid();
@mkdir($TMP, 0700, true);
$F = []; $C = []; $U = [];
register_shutdown_function(function () use (&$F, &$C, &$U, $TMP) {
    exec('rm -rf ' . escapeshellarg($TMP));
    foreach ($F as $id) {
        foreach (['alert_policies', 'alert_incidents', 'firewall_agents', 'agent_request_nonces', 'audit_log', 'system_logs', 'firewall_commands'] as $t) {
            try { db()->prepare("DELETE FROM {$t} WHERE firewall_id = ?")->execute([$id]); } catch (Throwable $e) {}
        }
        db()->prepare('DELETE FROM firewalls WHERE id = ?')->execute([$id]);
    }
    foreach ($U as $u) {
        db()->prepare('DELETE FROM user_customer_scopes WHERE user_id = ?')->execute([$u['user_id']]);
        db()->prepare('DELETE FROM users WHERE id = ?')->execute([$u['user_id']]);
    }
    foreach ($C as $id) { db()->prepare('DELETE FROM customers WHERE id = ?')->execute([$id]); }
});

$py = trim((string)shell_exec('command -v python3'));
$collector = TEST_ROOT . '/plugin/os-opnmanager-agent/src/opnsense/scripts/OPNsense/OPNManagerAgent/health_collect.py';
$fx = TEST_ROOT . '/tests/fixtures/agent';
$src = (string)file_get_contents($collector);
file_put_contents("{$TMP}/h.py", <<<PY
import importlib.util, json, sys
spec = importlib.util.spec_from_file_location("hc", sys.argv[1]); hc = importlib.util.module_from_spec(spec); spec.loader.exec_module(hc)
op, arg = sys.argv[2], sys.argv[3]
text = open(arg).read() if arg.startswith("/") else arg
print(json.dumps(hc.parse_pkg_audit_json(text) if op == "json" else hc.parse_pkg_audit_text(text)))
PY);
$parse = fn(string $op, string $arg) => json_decode((string)shell_exec(escapeshellarg($py) . ' -I ' . escapeshellarg("{$TMP}/h.py") . ' '
    . escapeshellarg($collector) . ' ' . escapeshellarg($op) . ' ' . escapeshellarg($arg) . ' 2>&1'), true);

// ---------------------------------------------------------------------------------------------------------------------
T::group('Agent: pkg audit parsers');
$j = $parse('json', "{$fx}/pkg-audit-raw.json");
T::ok(is_array($j) && count($j) === 2 && $j[0]['name'] === 'curl' && $j[0]['version'] === '8.10.1' && $j[1]['name'] === 'py311-cryptography',
      '--raw=json: two vulnerable packages with their installed versions');
T::eq(['00000000-1111-2222-3333-444444444444', '55555555-6666-7777-8888-999999999999'], array_column($j[0]['issues'] ?? [], 'id'),
      'the VuXML id of each advisory is taken from its URL');
T::eq(['CVE-2099-00002', 'CVE-2099-00003'], $j[0]['issues'][1]['cves'] ?? null, 'CVEs per advisory');
T::eq(['>= 7.0 : < 8.11.1'], $j[0]['issues'][1]['affected'] ?? null, 'affected version ranges');
T::eq([], $j[1]['issues'][0]['cves'] ?? null, 'an advisory without a CVE still counts');
T::eq([], $parse('json', "{$fx}/pkg-audit-raw-clean.json"), 'a clean audit ({"pkg_count": 0}, no packages key) is an explicit empty list');
T::eq(null, $parse('json', 'pkg: vulnxml file /var/db/pkg/vuln.xml does not exist'), 'an error message is not an audit (None, so nothing is stored)');
T::eq(null, $parse('json', ''), 'no output is not an audit');
T::eq(null, $parse('json', '{"something": "else"}'), 'JSON without pkg_count is not an audit');
$t = $parse('text', "{$fx}/pkg-audit-text.txt");
T::ok(is_array($t) && array_column($t, 'name') === ['curl', 'py311-cryptography'] && array_column($t, 'version') === ['8.10.1', '41.0.7_1,1'],
      'plain-text fallback: the same packages; names containing hyphens split at the last one');
T::eq(array_column($j[0]['issues'], 'id'), array_column($t[0]['issues'] ?? [], 'id'), 'plain-text fallback: the same advisories');
T::eq(['CVE-2099-00003', 'CVE-2099-00002'], $t[0]['issues'][1]['cves'] ?? null, 'plain-text fallback: CVEs');
T::eq([], $parse('text', "{$fx}/pkg-audit-text-clean.txt"), 'plain-text fallback: a clean audit');
T::eq(null, $parse('text', 'pkg: cannot fetch vuln.xml'), 'plain-text fallback: a failed fetch is not an audit');
T::ok(str_contains($src, '["pkg", "audit", "-F", "-q", "--raw=json"]') && str_contains($src, 'timeout=180'),
      'pkg audit -F -q --raw=json, with a timeout');
T::ok(str_contains($src, '("vulns", collect_vulns)'), 'reported in the check-in as health.vulns');

// ---------------------------------------------------------------------------------------------------------------------
T::group('Agent: background refresh');
@mkdir("{$TMP}/bin", 0700);
@mkdir("{$TMP}/state", 0700);
$fake = "#!/bin/sh\necho \"\$*\" >> {$TMP}/pkg.calls\n"
      . "case \"\$1\" in\n"
      . "  upgrade) echo 'Your packages are up to date.' ;;\n"
      . "  audit) if [ -f {$TMP}/fail ]; then echo 'pkg: cannot fetch vuln.xml' >&2; exit 1; fi; sleep 1; cat " . escapeshellarg("{$fx}/pkg-audit-raw.json") . "; exit 1 ;;\n"
      . "esac\n";
file_put_contents("{$TMP}/bin/pkg", $fake);
chmod("{$TMP}/bin/pkg", 0700);
$collect = fn() => json_decode((string)shell_exec('OPNMGR_AGENT_STATE_DIR=' . escapeshellarg("{$TMP}/state") . ' PATH=' . escapeshellarg("{$TMP}/bin:/usr/bin:/bin")
    . ' ' . escapeshellarg($py) . ' -I -c ' . escapeshellarg('import importlib.util,json,sys; s=importlib.util.spec_from_file_location("hc",sys.argv[1]); m=importlib.util.module_from_spec(s); s.loader.exec_module(m); print(json.dumps(m.collect_vulns()))')
    . ' ' . escapeshellarg($collector) . ' 2>&1'), true);
$waitState = function () use ($TMP) {
    for ($i = 0; $i < 50 && is_file("{$TMP}/state/pkg_refresh.lock"); $i++) { usleep(100000); }
    usleep(200000);
};
$t0 = microtime(true);
$first = $collect();
$fast = microtime(true) - $t0 < 1.5;
$waitState();
$second = $collect();
T::ok($first === null && $fast, 'no audit yet: the collector returns at once and reports nothing (it does not wait for pkg)');
T::ok(is_array($second) && count($second['packages']) === 2 && $second['source'] === 'pkg-audit', 'the next collection reports the audit');
$calls = file("{$TMP}/pkg.calls", FILE_IGNORE_NEW_LINES) ?: [];
T::ok(in_array('upgrade -n', $calls, true) && in_array('audit -F -q --raw=json', $calls, true), 'the refresher ran the update check and the audit');
// A failed audit keeps the last good one and is not retried on every check-in.
touch("{$TMP}/fail");
$st = json_decode((string)file_get_contents("{$TMP}/state/pkg_audit.json"), true);
$st['checked_at'] -= 7 * 3600;
file_put_contents("{$TMP}/state/pkg_audit.json", json_encode($st));
file_put_contents("{$TMP}/pkg.calls", '');
$collect();
$waitState();
$after = json_decode((string)file_get_contents("{$TMP}/state/pkg_audit.json"), true);
T::ok(count($after['packages'] ?? []) === 2 && !empty($after['attempted_at']), 'a failed audit keeps the previous result and records the attempt');
T::eq(2, count(array_filter(file("{$TMP}/pkg.calls", FILE_IGNORE_NEW_LINES) ?: [], fn($l) => str_starts_with($l, 'audit'))),
      'it tried --raw=json, then the plain report');
file_put_contents("{$TMP}/pkg.calls", '');
$third = $collect();
$waitState();
T::ok(is_array($third) && count($third['packages']) === 2 && (file_get_contents("{$TMP}/pkg.calls") === ''), 'and does not try again within the hour');

// ---------------------------------------------------------------------------------------------------------------------
T::group('Ingestion through the signed check-in');
foreach (['Alpha', 'Bravo'] as $n) {
    db()->prepare('INSERT INTO customers (name) VALUES (?)')->execute(['__vt ' . $n . ' ' . bin2hex(random_bytes(3))]);
    $C[$n] = (int)db()->lastInsertId();
}
$mkfw = function (string $tag, int $cid, string $family = 'opnsense', ?string $flavor = null) use (&$F) {
    $hw = md5('vt-' . $tag . random_bytes(6));
    $key = opnmgr_random_secret(32);
    $secret = opnmgr_random_secret(32);
    db()->prepare('INSERT INTO firewalls (hostname, hardware_id, ip_address, agent_api_key, agent_api_secret, api_key_confirmed, api_key_issued_at,
                   status, customer_id, platform_family, agent_flavor, last_checkin) VALUES (?,?,?,?,?,1,NOW(),"online",?,?,?,NOW())')
        ->execute(['__vt_' . $tag . '_' . bin2hex(random_bytes(2)) . '.example', $hw, '198.51.100.31', opnmgr_encrypt($key), opnmgr_encrypt($secret), $cid, $family, $flavor]);
    $id = (int)db()->lastInsertId();
    $F[$tag] = $id;
    return ['id' => $id, 'hw' => $hw, 'key' => $key, 'secret' => $secret];
};
$checkin = function (array $fw, array $payload) {
    $body = json_encode(array_merge(['hardware_id' => $fw['hw'], 'agent_version' => '1.9.4', 'opnsense_version' => '26.7.11'], $payload));
    $ts = (string)time();
    $nonce = bin2hex(random_bytes(12));
    $sig = hash_hmac('sha256', implode("\n", ['POST', '/agent_checkin.php', $ts, $nonce, hash('sha256', $body)]), $fw['secret']);
    return call_endpoint('agent_checkin.php', ['body' => $body, 'headers' => ['X-OPNMGR-API-Key' => $fw['key'], 'X-OPNMGR-Timestamp' => $ts,
                                                                               'X-OPNMGR-Nonce' => $nonce, 'X-OPNMGR-Signature' => $sig]]);
};
$count = fn(int $id) => (int)db()->query("SELECT COUNT(*) FROM firewall_vulnerable_packages WHERE firewall_id = {$id}")->fetchColumn();
$checkedAt = fn(int $id) => db()->query("SELECT vulns_checked_at FROM firewalls WHERE id = {$id}")->fetchColumn();

$a1 = $mkfw('a1', $C['Alpha']);
$audit = ['checked_at' => time() - 60, 'source' => 'pkg-audit', 'packages' => $j];
$r = $checkin($a1, ['health' => ['vulns' => $audit]]);
T::eq(200, $r['status'], 'check-in accepted (' . substr($r['body'], 0, 100) . ')');
T::eq(3, $count($a1['id']), 'one row per package and advisory: 2 for curl, 1 for py311-cryptography');
$row = db()->query("SELECT * FROM firewall_vulnerable_packages WHERE firewall_id = {$a1['id']} AND advisory_id = '55555555-6666-7777-8888-999999999999'")->fetch(PDO::FETCH_ASSOC);
T::ok($row && $row['package'] === 'curl' && $row['version'] === '8.10.1' && $row['cves'] === 'CVE-2099-00002,CVE-2099-00003'
      && str_starts_with((string)$row['url'], 'https://vuxml.FreeBSD.org/') && $row['affected'] === '>= 7.0 : < 8.11.1', 'advisory, CVEs, URL and affected range stored');
T::ok($checkedAt($a1['id']) !== null, 'the firewall records when it was audited');
$firstSeen = $row['first_seen_at'];

$r = $checkin($a1, ['health' => ['gateways' => []]]);
T::ok($r['status'] === 200 && $count($a1['id']) === 3, 'a check-in without health.vulns (older agent, audit not run yet) changes nothing');
foreach ([['packages' => 'curl'], ['checked_at' => time()], ['packages' => ['curl' => ['version' => '1']]], 'garbage'] as $i => $bad) {
    $checkin($a1, ['health' => ['vulns' => $bad]]);
    T::eq(3, $count($a1['id']), 'a malformed report changes nothing (' . ['packages not a list', 'packages missing', 'packages an object', 'not an object'][$i] . ')');
}
db()->exec("UPDATE firewall_vulnerable_packages SET first_seen_at = NOW() - INTERVAL 3 DAY WHERE firewall_id = {$a1['id']}");
$checkin($a1, ['health' => ['vulns' => array_merge($audit, ['checked_at' => time()])]]);
$fs = db()->query("SELECT MIN(first_seen_at) FROM firewall_vulnerable_packages WHERE firewall_id = {$a1['id']}")->fetchColumn();
T::ok(strtotime((string)$fs) < time() - 2 * 86400, 'an advisory reported again keeps when it was first seen');

// Hostile values: dropped or neutralised, never trusted.
$hostile = ['checked_at' => time(), 'packages' => [
    ['name' => '$(id)', 'version' => '1', 'issues' => [['description' => 'x']]],
    ['name' => 'evil', 'version' => '1.0"><script>', 'issues' => [
        ['id' => '<script>', 'description' => '<script>alert(1)</script>', 'cves' => ['CVE-2099-0001<b>', 'CVE-2099-12345', 'nope'], 'url' => 'javascript:alert(1)'],
        ['description' => 'second', 'url' => 'https://example.org/a" onmouseover="x'],
    ]],
]];
health_ingest($a1['id'], ['vulns' => $hostile]);
$rows = db()->query("SELECT * FROM firewall_vulnerable_packages WHERE firewall_id = {$a1['id']} ORDER BY id")->fetchAll(PDO::FETCH_ASSOC);
T::eq(['evil'], array_values(array_unique(array_column($rows, 'package'))), 'a package name that is not a package name is dropped');
T::eq('', $rows[0]['version'] ?? null, 'a version with markup is blanked');
T::ok(count($rows) === 2 && $rows[0]['cves'] === 'CVE-2099-12345' && $rows[0]['url'] === null && $rows[0]['advisory_id'] === null,
      'only well-formed CVE ids are kept; a javascript: URL and a malformed advisory id are not');
T::ok(count($rows) === 2 && $rows[1]['url'] === null, 'a URL with quotes or spaces is not kept');

// Oversized: capped, and the check-in still succeeds.
$big = ['checked_at' => time(), 'packages' => []];
for ($p = 0; $p < 400; $p++) {
    $big['packages'][] = ['name' => "pkg{$p}", 'version' => '1.0', 'issues' => array_map(fn($i) => ['description' => str_repeat('d', 5000), 'cves' => array_map(fn($c) => sprintf('CVE-2099-%05d', $c), range(1, 100)),
                                                                                                  'url' => "https://vuxml.freebsd.org/freebsd/{$p}-{$i}0000000.html"], range(1, 40))];
}
$r = $checkin($a1, ['health' => ['vulns' => $big]]);
$st = db()->query("SELECT COUNT(DISTINCT package), COUNT(*), MAX(CHAR_LENGTH(description)), MAX(CHAR_LENGTH(cves)) FROM firewall_vulnerable_packages WHERE firewall_id = {$a1['id']}")->fetch(PDO::FETCH_NUM);
T::ok($r['status'] === 200 && (int)$st[0] === VULNS_MAX_PACKAGES && (int)$st[1] === VULNS_MAX_PACKAGES * VULNS_MAX_ISSUES && (int)$st[2] === 300 && (int)$st[3] <= 600,
      sprintf('an oversized report is capped (%d packages, %d advisories, text clamped)', (int)$st[0], (int)$st[1]));

$checkin($a1, ['health' => ['vulns' => ['checked_at' => time(), 'source' => 'pkg-audit', 'packages' => []]]]);
T::ok($count($a1['id']) === 0 && $checkedAt($a1['id']) !== null, 'an explicit empty audit clears the list: audited, nothing vulnerable');
$checkin($a1, ['health' => ['vulns' => $audit]]);

// ---------------------------------------------------------------------------------------------------------------------
T::group('Summary, dashboard widget and scope');
$a2 = $mkfw('a2', $C['Alpha']);                          // never reported: an older agent
$a3 = $mkfw('a3', $C['Alpha']);
health_ingest($a3['id'], ['vulns' => ['checked_at' => time() - 2 * 86400, 'packages' => []]]);   // clean, but stale
$b1 = $mkfw('b1', $C['Bravo']);
health_ingest($b1['id'], ['vulns' => ['checked_at' => time(), 'packages' => [['name' => 'bravo-only-pkg', 'version' => '2', 'issues' => [['description' => 'b']]]]]]);
$pf = $mkfw('pf', $C['Bravo'], 'pfsense', 'pfsense-agent');
$s = vulns_summary([$a1['id'], $a2['id'], $a3['id'], $pf['id']]);
T::ok($s[$a1['id']]['reported'] && $s[$a1['id']]['packages'] === 2 && $s[$a1['id']]['advisories'] === 3 && $s[$a1['id']]['cves'] === 3,
      'summary: packages, advisories and distinct CVEs');
T::ok(!$s[$a2['id']]['reported'] && $s[$a2['id']]['not_reported'] === 'Not reported (agent 1.9.4 or later)', 'summary: an older agent is not reported, with why');
T::ok($s[$a3['id']]['reported'] && $s[$a3['id']]['packages'] === 0 && $s[$a3['id']]['stale'], 'summary: a clean audit older than a day is stale');
T::ok(str_contains($s[$pf['id']]['not_reported'], 'pfSense agent 1.0.3 or later'), 'summary: a pfSense firewall that has not reported says which pfSense agent reports packages (1.0.3)');
// 3.144.0: fixable now (an update waiting on the firewall replaces the package) versus no fix released yet.
T::eq([], $s[$a1['id']]['fixable'], 'summary: with no update waiting, nothing is fixable now');
db()->prepare('INSERT INTO firewall_package_updates (firewall_id, name, current_version, new_version, checked_at) VALUES (?, "curl", "1", "9.9.9", NOW())')->execute([$a1['id']]);
$s = vulns_summary([$a1['id']]);
T::eq(['curl' => '9.9.9'], $s[$a1['id']]['fixable'], 'summary: a vulnerable package with an update waiting is fixable now, with the version');

foreach (['admin', 'technician'] as $role) {
    db()->prepare('INSERT INTO users (username, password, role, is_active, totp_secret) VALUES (?, "x", ?, 1, "JBSWY3DPEHPK3PXP")')->execute(['__vt_' . $role . bin2hex(random_bytes(3)), $role]);
    $uid = (int)db()->lastInsertId();
    $U[$role] = ['user_id' => $uid, 'username' => 'u' . $uid, 'role' => $role, 'session_version' => 0, 'twofa_verified' => true,
                 'login_time' => time(), 'last_activity' => time(), 'last_regenerated' => time(), 'csrf_token' => str_repeat('v', 64)];
}
scope_set_customers($U['technician']['user_id'], [$C['Alpha']]);
$widget = function (string $role) use (&$U) {
    $_SESSION = $U[$role];
    if (function_exists('scope_reset_cache')) { scope_reset_cache(); }
    $out = dashboard_provider_sec_vulnerable_packages(new DashCtx([], $U[$role]['user_id']), ['rows' => 50], [], []);
    $by = [];
    foreach ($out['rows'] as $r) { $by[$r['cells']['fw']['text']] = $r['cells']; }
    return [$out, $by];
};
$host = fn(int $id) => (string)db()->query("SELECT hostname FROM firewalls WHERE id = {$id}")->fetchColumn();
[$out, $by] = $widget('admin');
$reg = dashboard_widget_registry();
T::ok(isset($reg['sec_vulnerable_packages']) && $reg['sec_vulnerable_packages']['available'] && $reg['sec_vulnerable_packages']['cap'] === 'security.view',
      'the widget is registered, available, and needs security.view');
T::ok(str_starts_with((string)$out['rows'][0]['cells']['state']['text'], '2 vulnerable') || str_starts_with((string)$out['rows'][0]['cells']['state']['text'], '1 vulnerable'),
      'vulnerable firewalls are listed first');
T::ok(($by[$host($a1['id'])]['state']['text'] ?? '') === '2 vulnerable · 3 CVEs · 1 fixable now' && ($by[$host($a1['id'])]['state']['tone'] ?? '') === 'danger'
      && str_contains($by[$host($a1['id'])]['pk']['text'] ?? '', 'curl')
      && str_contains($by[$host($a1['id'])]['state']['href'] ?? '', '#vulnerable-packages'), 'a vulnerable firewall: count, CVEs, packages, a link to its details');
T::eq('Not reported (agent 1.9.4 or later)', $by[$host($a2['id'])]['state']['text'] ?? null, 'an older agent: not reported (agent 1.9.4 or later)');
T::ok(($by[$host($a3['id'])]['state']['text'] ?? '') === 'None known' && str_contains($by[$host($a3['id'])]['at']['text'] ?? '', 'stale'), 'a clean audit: none known, marked stale when old');
[$out, $by] = $widget('technician');
$hosts = array_keys($by);
T::ok(in_array($host($a1['id']), $hosts, true) && !in_array($host($b1['id']), $hosts, true) && !in_array($host($pf['id']), $hosts, true),
      'a technician scoped to Alpha sees only Alpha firewalls');
$_SESSION = [];

// ---------------------------------------------------------------------------------------------------------------------
T::group('Details page and Security Center');
health_ingest($a1['id'], ['vulns' => ['checked_at' => time(), 'packages' => array_merge($j, [['name' => 'markup', 'version' => '1', 'issues' => [
    ['description' => '<img src=x onerror=alert(1)>', 'cves' => ['CVE-2099-55555'], 'url' => 'https://vuxml.freebsd.org/freebsd/bbbbbbbb-0000-0000-0000-000000000000.html']]]])]]);
$html = vulns_panel_html(['id' => $a1['id']]);
T::ok(str_contains($html, 'curl') && str_contains($html, 'CVE-2099-00002') && str_contains($html, 'https://www.cve.org/CVERecord?id=CVE-2099-00002')
      && str_contains($html, 'vuxml.FreeBSD.org/freebsd/55555555'), 'the panel lists packages, advisories and CVEs with links');
T::ok(!str_contains($html, '<img src=x') && str_contains($html, '&lt;img src=x onerror=alert(1)&gt;'), 'reported text is escaped');
T::ok(str_contains($html, 'Update to 9.9.9') && str_contains($html, 'No fix yet') && str_contains($html, '1 can be fixed now'), 'the panel says which package an update fixes and which have no fix yet');
db()->prepare('DELETE FROM firewall_package_updates WHERE firewall_id = ?')->execute([$a1['id']]);
$noFix = vulns_panel_html(['id' => $a1['id']]);
T::ok(str_contains($noFix, 'None has a fixed package yet') && str_contains($noFix, 'tone-warning'), 'with nothing to install, it says so in amber, not red');
$sc0 = call_endpoint('security_center.php', ['method' => 'GET', 'session' => $U['admin']]);
T::ok(str_contains($sc0['body'], 'no fix released yet'), 'the Security Center says no fix is released yet');
T::ok(str_contains(vulns_panel_html(['id' => $a2['id']]), 'Not reported (agent 1.9.4 or later)'), 'an older agent: not reported (agent 1.9.4 or later)');
T::ok(str_contains(vulns_panel_html(['id' => $a3['id']]), 'None known') && str_contains(vulns_panel_html(['id' => $a3['id']]), 'Stale'), 'a clean, stale audit says so');

$page = call_endpoint('firewall_details.php', ['method' => 'GET', 'session' => $U['admin'], 'get' => ['id' => $a1['id']]]);
T::ok($page['status'] === 200 && str_contains($page['body'], 'id="vulnerable-packages"') && str_contains($page['body'], 'CVE-2099-00003')
      && !str_contains($page['body'], '<img src=x'), 'firewall_details.php renders the section, escaped');
$page = call_endpoint('firewall_details.php', ['method' => 'GET', 'session' => $U['technician'], 'get' => ['id' => $b1['id']]]);
T::ok(!str_contains($page['body'], 'bravo-only-pkg'), "a technician scoped to Alpha cannot open a Bravo firewall's packages");
$sc = call_endpoint('security_center.php', ['method' => 'GET', 'session' => $U['admin']]);
T::ok($sc['status'] === 200 && str_contains($sc['body'], 'Vulnerable packages') && str_contains($sc['body'], '3 packages')
      && str_contains($sc['body'], 'firewall_details.php?id=' . $a1['id'] . '#vulnerable-packages'), 'the Security Center shows vulnerable packages per firewall');
$sc = call_endpoint('security_center.php', ['method' => 'GET', 'session' => $U['technician']]);
T::ok(!str_contains($sc['body'], 'firewall_details.php?id=' . $b1['id'] . '#'), 'and honours the customer scope');

// ---------------------------------------------------------------------------------------------------------------------
T::group('Alert condition: opt-in');
T::ok(isset(ALERT_TYPES['security.vulnerable_packages']) && isset(alert_policy_catalogue()['security.vulnerable_packages']), 'a known, configurable condition');
T::ok(alert_policy_is_opt_in('security.vulnerable_packages'), 'opt-in: silent until a threshold is set');
T::ok(isset(ALERT_TYPES['security.blocked_surge']), 'the blocked-traffic surge condition can now raise an incident too (it was missing from ALERT_TYPES)');
$runEval = function () use ($a1): array {
    $o = [];
    exec('DB_NAME=' . escapeshellarg((string)getenv('DB_NAME')) . ' ' . escapeshellarg(PHP_BINARY) . ' ' . escapeshellarg(TEST_ROOT . '/cron/evaluate_alerts.php') . ' --dry-run 2>&1', $o);
    return array_values(array_filter($o, fn($l) => str_contains($l, 'security.vulnerable_packages') && str_contains($l, "fw={$a1['id']} ")));
};
db()->exec("UPDATE firewalls SET alerts_enabled = 1 WHERE id = {$a1['id']}");
T::eq([], $runEval(), 'no threshold: nothing raised although three packages are vulnerable');
alert_policy_set('security.vulnerable_packages', $a1['id'], '', true, '1', 'test');
$lines = $runEval();
T::ok((bool)array_filter($lines, fn($l) => str_contains($l, 'RAISE') && str_contains($l, '3 vulnerable packages')), 'threshold 1: raised (' . implode(' | ', $lines) . ')');
alert_policy_set('security.vulnerable_packages', $a1['id'], '', true, '5', 'test');
T::ok(!array_filter($runEval(), fn($l) => str_contains($l, 'RAISE')), 'threshold 5: not raised');
alert_policy_clear('security.vulnerable_packages', $a1['id'], '');

exit(T::summary());
