<?php
/**
 * Exploitation data for reported CVEs (3.131.0, migration 0082, inc/cve_intel.php): the CISA KEV catalog and FIRST
 * EPSS scores, their download rules, and where they are shown (firewall panel, Security Center, dashboard widget,
 * public API, the opt-in alert condition) plus the CI dependency audit's marks.
 *
 * All data is synthetic (CVE-2099-*, CVE-2098-*), shaped after the published files; the downloads go through the test
 * seam $GLOBALS['CVE_INTEL_FETCH'] and the dependency audit reads local files, so nothing is contacted.
 *
 *   tests/lib/make_test_db.sh && DB_NAME=opnsense_fw_test php tests/cve_intel_test.php
 */
require_once __DIR__ . '/bootstrap.php';
require_once TEST_ROOT . '/inc/bootstrap_agent.php';
require_once TEST_ROOT . '/inc/crypto.php';
require_once TEST_ROOT . '/inc/auth.php';
require_once TEST_ROOT . '/inc/permissions.php';
require_once TEST_ROOT . '/inc/firewall_health.php';
require_once TEST_ROOT . '/inc/firewall_vulns.php';
require_once TEST_ROOT . '/inc/cve_intel.php';
require_once TEST_ROOT . '/inc/alerting.php';
require_once TEST_ROOT . '/inc/alert_policy.php';
require_once TEST_ROOT . '/inc/dashboard/data.php';
require_once TEST_ROOT . '/inc/public_api.php';

if (strpos((string)db()->query('SELECT DATABASE()')->fetchColumn(), 'opnsense_fw_test') !== 0) {
    fwrite(STDERR, "Refusing: not connected to a test database\n");
    exit(2);
}

$TMP = sys_get_temp_dir() . '/opnmgr-cveintel-' . getmypid();
@mkdir($TMP, 0700, true);
$F = []; $U = [];
$saved = db()->query("SELECT `value` FROM settings WHERE `name` = 'cve_intel_enabled'")->fetchColumn();
register_shutdown_function(function () use (&$F, &$U, $TMP, $saved) {
    exec('rm -rf ' . escapeshellarg($TMP));
    foreach ($F as $id) {
        foreach (['alert_policies', 'alert_incidents', 'firewall_vulnerable_packages', 'audit_log', 'system_logs'] as $t) {
            try { db()->prepare("DELETE FROM {$t} WHERE firewall_id = ?")->execute([$id]); } catch (Throwable $e) {}
        }
        db()->prepare('DELETE FROM firewalls WHERE id = ?')->execute([$id]);
    }
    foreach ($U as $u) { db()->prepare('DELETE FROM users WHERE id = ?')->execute([$u['user_id']]); }
    db()->exec('DELETE FROM cve_kev');
    db()->exec('DELETE FROM cve_epss');
    db()->exec('UPDATE cve_intel_sources SET version = NULL, entries = 0, etag = NULL, last_modified = NULL, last_attempt_at = NULL,
                last_success_at = NULL, next_refresh_at = NULL, consecutive_failures = 0, last_error = NULL');
    db()->prepare("INSERT INTO settings (`name`, `value`) VALUES ('cve_intel_enabled', ?) ON DUPLICATE KEY UPDATE `value` = VALUES(`value`)")
        ->execute([$saved === false ? '1' : $saved]);
});

// --- synthetic published files ---------------------------------------------------------------------------------------
$kevJson = function (int $filler, array $extra = [], string $version = '2099.01.02') {
    $v = [];
    foreach ($extra as $cve => $o) {
        $v[] = $o + ['cveID' => $cve, 'vendorProject' => 'Example', 'product' => 'Widget', 'vulnerabilityName' => "Widget flaw {$cve}",
                     'dateAdded' => '2099-01-01', 'dueDate' => '2099-01-22', 'knownRansomwareCampaignUse' => 'Unknown'];
    }
    for ($i = 0; $i < $filler; $i++) {
        $v[] = ['cveID' => sprintf('CVE-2097-%05d', $i), 'vendorProject' => 'Filler', 'product' => 'P', 'vulnerabilityName' => 'n',
                'dateAdded' => '2098-01-01', 'dueDate' => '2098-02-01', 'knownRansomwareCampaignUse' => 'Unknown'];
    }
    return json_encode(['title' => 'CISA Catalog of Known Exploited Vulnerabilities', 'catalogVersion' => $version, 'count' => count($v), 'vulnerabilities' => $v]);
};
$epssCsv = function (int $filler, array $scores, string $date = '2099-01-02', bool $gz = true) {
    $s = "#model_version:v2099.01.01,score_date:{$date}T12:00:00Z\ncve,epss,percentile\n";
    foreach ($scores as $cve => [$e, $p]) { $s .= "{$cve},{$e},{$p}\n"; }
    for ($i = 0; $i < $filler; $i++) { $s .= sprintf("CVE-2098-%06d,0.00010,0.01000\n", $i); }
    return $gz ? gzencode($s) : $s;
};
$KEV = ['CVE-2099-10001' => ['knownRansomwareCampaignUse' => 'Known'], 'CVE-2099-10002' => []];
$EPSS = ['CVE-2099-10001' => ['0.94210', '0.99950'], 'CVE-2099-10003' => ['0.01230', '0.70000'], 'CVE-2099-10004' => ['0.00042', '0.10000']];

// ---------------------------------------------------------------------------------------------------------------------
T::group('Parsers');
$p = cve_intel_parse_kev($kevJson(3, $KEV + ['cve-2099-10005' => [], 'CVE-BAD' => [], 'CVE-2099-10006' => ['vulnerabilityName' => "x\x07<b>y</b>", 'dateAdded' => '2099-02-30']]));
T::ok($p !== null && $p['version'] === '2099.01.02', 'the KEV catalog parses, with its catalogVersion');
T::ok(isset($p['rows']['CVE-2099-10001'], $p['rows']['CVE-2099-10005']) && !isset($p['rows']['CVE-BAD']), 'CVE ids are validated and upper-cased; malformed ones dropped');
T::eq(1, $p['rows']['CVE-2099-10001']['ransomware'], 'known ransomware use is kept');
T::eq(0, $p['rows']['CVE-2099-10002']['ransomware'], '"Unknown" ransomware use is 0');
T::ok(!str_contains($p['rows']['CVE-2099-10006']['name'], "\x07") && $p['rows']['CVE-2099-10006']['date_added'] === null,
      'control characters are removed and an impossible date is null');
T::eq(null, cve_intel_parse_kev('{"title": "something else"}'), 'JSON without a vulnerabilities list is not the catalog');
T::eq(null, cve_intel_parse_kev('<html>error</html>'), 'an HTML error page is not the catalog');

$want = ['CVE-2099-10001' => true, 'CVE-2099-10003' => true, 'CVE-2099-19999' => true];
$e = cve_intel_parse_epss($epssCsv(5, $EPSS + ['CVE-2099-10007' => ['1.5', '0.5'], 'junk' => ['0.1', '0.1']]), $want);
T::ok($e !== null && $e['score_date'] === '2099-01-02' && $e['model'] === 'v2099.01.01', 'the gzip EPSS file parses, with its score date and model');
T::eq(['CVE-2099-10001', 'CVE-2099-10003'], array_keys($e['rows']), 'only the wanted CVEs are kept (an unscored wanted CVE is simply absent)');
T::eq(8, $e['total'], 'the total counts every valid row; out-of-range and malformed rows are not counted');
T::ok(abs($e['rows']['CVE-2099-10001']['epss'] - 0.9421) < 1e-9, 'scores are read exactly');
T::ok(cve_intel_parse_epss($epssCsv(1, $EPSS, '2099-01-02', false), $want) !== null, 'an uncompressed file parses too');
T::eq(null, cve_intel_parse_epss("cve,score\nCVE-2099-1,0.1\n", $want), 'a different header is not an EPSS file');
T::eq(null, cve_intel_parse_epss("\x1f\x8bnot really gzip", $want), 'corrupt gzip is refused');
T::eq('94%', cve_intel_pct(0.9421), 'percentages: 94%');
T::eq('1.2%', cve_intel_pct(0.0123), 'percentages: 1.2%');
T::eq('0.04%', cve_intel_pct(0.00042), 'percentages: 0.04%');
T::eq('99%', cve_intel_pct(0.99999), 'percentages: 0.99999 is 99%, never rounded up to a certainty');

// --- fixtures: two firewalls with vulnerable packages ----------------------------------------------------------------
$tag = bin2hex(random_bytes(3));
$mkfw = function (string $n) use (&$F, $tag) {
    db()->prepare('INSERT INTO firewalls (hostname, hardware_id, ip_address, status, last_checkin, agent_version, alerts_enabled) VALUES (?,?,?,"online",NOW(),"1.9.8",1)')
        ->execute(["__ci_{$tag}_{$n}.example", "hw-ci-{$tag}-{$n}", '198.51.100.41']);
    return $F[$n] = (int)db()->lastInsertId();
};
$a = $mkfw('a');
$b = $mkfw('b');
health_ingest_vulns($a, ['checked_at' => time(), 'packages' => [
    ['name' => 'curl', 'version' => '8.10.1', 'issues' => [['id' => 'aaaaaaaa-0000-0000-0000-000000000001', 'description' => 'curl: several flaws',
        'cves' => ['CVE-2099-10001', 'CVE-2099-10003']]]],
    ['name' => 'unbound', 'version' => '1.20', 'issues' => [['id' => 'aaaaaaaa-0000-0000-0000-000000000002', 'description' => 'unbound: flaw',
        'cves' => ['CVE-2099-10002']]]],
    ['name' => 'python', 'version' => '3.13', 'issues' => [['id' => 'aaaaaaaa-0000-0000-0000-000000000003', 'description' => 'python: minor',
        'cves' => ['CVE-2099-10004']]]],
]]);
health_ingest_vulns($b, ['checked_at' => time(), 'packages' => [
    ['name' => 'python', 'version' => '3.13', 'issues' => [['id' => 'aaaaaaaa-0000-0000-0000-000000000003', 'description' => 'python: minor',
        'cves' => ['CVE-2099-10004']]]],
]]);
$w = array_values(array_filter(array_keys(cve_intel_wanted()), fn($c) => str_starts_with($c, 'CVE-2099-')));
sort($w);
T::eq(['CVE-2099-10001', 'CVE-2099-10002', 'CVE-2099-10003', 'CVE-2099-10004'], $w, 'wanted CVEs: every CVE some firewall reports');

// Before any download: no claims either way.
db()->exec('DELETE FROM cve_kev'); db()->exec('DELETE FROM cve_epss');
db()->exec('UPDATE cve_intel_sources SET version = NULL, entries = 0, etag = NULL, last_modified = NULL, last_attempt_at = NULL, last_success_at = NULL, next_refresh_at = NULL, consecutive_failures = 0, last_error = NULL');
$html = vulns_panel_html(['id' => $a]);
T::ok(!str_contains($html, 'None of these CVEs is in the CISA') && str_contains($html, 'CISA KEV not downloaded yet'),
      'before the catalog is downloaded the panel does not claim "not known exploited"');

// ---------------------------------------------------------------------------------------------------------------------
T::group('Downloads');
$calls = [];
$responses = [];
$GLOBALS['CVE_INTEL_FETCH'] = function (string $url, array $headers) use (&$calls, &$responses) {
    $calls[] = ['url' => $url, 'headers' => $headers];
    $k = str_contains($url, 'cisa.gov') ? 'kev' : 'epss';
    return array_shift($responses[$k]) ?? ['ok' => false, 'status' => 0, 'error' => 'no response queued'];
};
db()->exec("UPDATE settings SET `value` = '0' WHERE `name` = 'cve_intel_enabled'");
T::eq([], cve_intel_refresh_due(), 'switched off (cve_intel_enabled = 0): nothing is downloaded');
T::eq([], $calls, 'and nothing is contacted');
db()->exec("UPDATE settings SET `value` = '1' WHERE `name` = 'cve_intel_enabled'");

$now = time();
$responses = ['kev' => [['ok' => true, 'status' => 200, 'headers' => ['etag' => '"k1"', 'last-modified' => 'Fri, 02 Jan 2099 00:00:00 GMT'], 'body' => $kevJson(600, $KEV)]],
              'epss' => [['ok' => true, 'status' => 200, 'headers' => [], 'body' => $epssCsv(100000, $EPSS)]]];
$r = cve_intel_refresh_due($now);
T::eq('updated', $r['kev']['outcome'] ?? null, 'KEV downloaded (' . ($r['kev']['detail'] ?? '') . ')');
T::eq('updated', $r['epss']['outcome'] ?? null, 'EPSS downloaded (' . ($r['epss']['detail'] ?? '') . ')');
T::eq(602, (int)db()->query('SELECT COUNT(*) FROM cve_kev')->fetchColumn(), 'the whole KEV catalog is stored');
T::eq(3, (int)db()->query('SELECT COUNT(*) FROM cve_epss')->fetchColumn(), 'only EPSS scores of reported CVEs are stored (3 of 100,003)');
T::ok(str_contains($calls[0]['url'], 'known_exploited_vulnerabilities.json') && str_contains($calls[1]['url'], 'epss_scores-current.csv.gz'),
      'the published files are fetched whole: no per-CVE query leaves the server');
$src = cve_intel_source('kev');
T::ok($src['version'] === '2099.01.02' && $src['etag'] === '"k1"' && strtotime($src['next_refresh_at']) === $now + 12 * 3600, 'KEV: version, ETag, next refresh in 12 hours');
T::ok(strtotime(cve_intel_source('epss')['next_refresh_at']) === $now + 86400, 'EPSS: next refresh in a day');
T::eq([], cve_intel_refresh_due($now + 60), 'nothing is due a minute later');

$calls = [];
$responses = ['kev' => [['ok' => true, 'status' => 304, 'headers' => [], 'body' => '']]];
$r = cve_intel_refresh_due($now + 12 * 3600 + 1);
T::eq('not_modified', $r['kev']['outcome'] ?? null, 'KEV: an unchanged catalog (304) keeps the data');
$first = reset($calls);
T::ok(is_array($first) && in_array('If-None-Match: "k1"', $first['headers'], true), 'KEV: the conditional request sends the stored ETag');
T::eq(602, (int)db()->query('SELECT COUNT(*) FROM cve_kev')->fetchColumn(), 'still 602 rows');

$t = $now + 2 * 86400;
$responses = ['kev' => [['ok' => true, 'status' => 200, 'headers' => [], 'body' => $kevJson(10, $KEV)]],
              'epss' => [['ok' => true, 'status' => 200, 'headers' => [], 'body' => $epssCsv(50, $EPSS)]]];
$r = cve_intel_refresh_due($t);
T::ok(($r['kev']['outcome'] ?? '') === 'failed' && str_contains($r['kev']['detail'], 'refused'), 'KEV: a catalog with 12 entries is refused (' . ($r['kev']['detail'] ?? '') . ')');
T::ok(($r['epss']['outcome'] ?? '') === 'failed' && str_contains($r['epss']['detail'], 'refused'), 'EPSS: a file scoring 53 CVEs is refused (truncated)');
T::eq(602, (int)db()->query('SELECT COUNT(*) FROM cve_kev')->fetchColumn(), 'the last good KEV catalog is kept');
T::eq(3, (int)db()->query('SELECT COUNT(*) FROM cve_epss')->fetchColumn(), 'the last good EPSS scores are kept');
$k = cve_intel_source('kev');
T::ok((int)$k['consecutive_failures'] === 1 && strtotime($k['next_refresh_at']) === $t + 3600 && $k['last_error'] !== null, 'a failure is recorded and retried in an hour');

$t2 = $t + 3601;
$responses = ['kev' => [['ok' => true, 'status' => 200, 'headers' => [], 'body' => $kevJson(400, $KEV)]],
              'epss' => [['ok' => false, 'status' => 503, 'error' => 'HTTP 503']]];
$r = cve_intel_refresh_due($t2);
T::ok(($r['kev']['outcome'] ?? '') === 'failed' && str_contains($r['kev']['detail'], '402'), 'KEV: shrinking by more than 20% is refused');
T::ok(($r['epss']['outcome'] ?? '') === 'failed' && str_contains($r['epss']['detail'], '503'), 'EPSS: a server error changes nothing (' . json_encode($r['epss'] ?? null) . ')');
T::ok(strtotime(cve_intel_source('kev')['next_refresh_at']) === $t2 + 7200, 'the second failure waits two hours');
$responses = ['kev' => [['ok' => true, 'status' => 200, 'headers' => [], 'body' => '<html>maintenance</html>']]];
$r = cve_intel_refresh_due($t2 + 7201);
T::ok(($r['kev']['outcome'] ?? '') === 'failed' && str_contains($r['kev']['detail'], 'not the KEV catalog'), 'KEV: an HTML page is refused');

// A newly reported CVE without a score makes EPSS due early (after 6 hours), once the source is healthy again.
$responses = ['kev' => [['ok' => true, 'status' => 200, 'headers' => [], 'body' => $kevJson(600, $KEV)]],
              'epss' => [['ok' => true, 'status' => 200, 'headers' => [], 'body' => $epssCsv(100000, $EPSS)]]];
$t3 = $t2 + 86400 * 2;
cve_intel_refresh_due($t3);
T::ok(!cve_intel_due('epss', $t3 + 7 * 3600), 'EPSS: a reported CVE EPSS does not score (CVE-2099-10002) does not make it due every six hours');
health_ingest_vulns($b, ['checked_at' => time(), 'packages' => [
    ['name' => 'python', 'version' => '3.13', 'issues' => [['id' => 'aaaaaaaa-0000-0000-0000-000000000003', 'description' => 'python: minor', 'cves' => ['CVE-2099-10004', 'CVE-2099-10008']]]],
]]);
// Reported after that download (the simulated clock runs ahead of the database's).
db()->prepare('UPDATE firewall_vulnerable_packages SET first_seen_at = ? WHERE firewall_id = ?')->execute([date('Y-m-d H:i:s', $t3 + 60), $b]);
T::ok(!cve_intel_due('epss', $t3 + 5 * 3600), 'a new unscored CVE: not before 6 hours have passed');
T::ok(cve_intel_due('epss', $t3 + 7 * 3600), 'a new unscored CVE: EPSS is due after 6 hours instead of waiting a day');

// ---------------------------------------------------------------------------------------------------------------------
T::group('Lookup, summary and pages');
$l = cve_intel_lookup(['CVE-2099-10001', 'cve-2099-10004', 'CVE-2099-19999', 'garbage']);
T::ok($l['CVE-2099-10001']['kev'] !== null && (int)$l['CVE-2099-10001']['kev']['ransomware'] === 1 && abs($l['CVE-2099-10001']['epss'] - 0.9421) < 1e-6,
      'lookup: KEV entry with ransomware use, and the EPSS score');
T::ok($l['CVE-2099-10004']['kev'] === null && $l['CVE-2099-10004']['epss'] !== null, 'lookup: lower-case input is canonicalised');
T::ok($l['CVE-2099-19999'] === ['kev' => null, 'epss' => null, 'percentile' => null] && !isset($l['garbage']), 'lookup: unknown CVEs have no data; malformed ids are ignored');

$s = vulns_summary([$a, $b]);
T::eq(2, $s[$a]['kev'], 'summary: two of the firewall\'s CVEs are known exploited');
T::eq(1, $s[$a]['kev_ransomware'], 'summary: one with known ransomware use');
T::eq(['curl', 'unbound'], $s[$a]['kev_packages'], 'summary: the packages to update first');
T::ok(abs($s[$a]['max_epss'] - 0.9421) < 1e-6, 'summary: the highest EPSS score');
T::ok($s[$b]['kev'] === 0 && $s[$b]['kev_packages'] === [] && abs($s[$b]['max_epss'] - 0.00042) < 1e-6, 'summary: a firewall without known exploited CVEs');

$html = vulns_panel_html(['id' => $a]);
T::ok(str_contains($html, '2 known exploited') && str_contains($html, '(curl, unbound)') && str_contains($html, '1 with known ransomware use'),
      'panel: the known exploited summary names the packages');
T::ok(substr_count($html, '>KEV</span>') === 2 && str_contains($html, '>Known exploited</span>') && str_contains($html, '>Ransomware</span>'),
      'panel: KEV CVEs are marked, and the advisory shows known exploited and ransomware');
T::ok(str_contains($html, 'EPSS 94%') && str_contains($html, 'text-warning') && str_contains($html, 'EPSS 0.04%'), 'panel: the highest EPSS per advisory, high scores emphasised');
T::ok(str_contains($html, 'CISA KEV catalog 2099.01.02') && str_contains($html, 'EPSS scores of 2099-01-02'), 'panel: which data is in use');
$hb = vulns_panel_html(['id' => $b]);
T::ok(str_contains($hb, 'None of these CVEs is in the CISA Known Exploited Vulnerabilities catalog'), 'panel: with the catalog loaded, "none known exploited" is stated');
db()->prepare("UPDATE cve_kev SET name = '<script>alert(1)</script>' WHERE cve = 'CVE-2099-10002'")->execute();
T::ok(!str_contains(vulns_panel_html(['id' => $a]), '<script>alert(1)'), 'panel: catalog text is escaped');

foreach (['admin'] as $role) {
    db()->prepare('INSERT INTO users (username, password, role, is_active, totp_secret) VALUES (?, "x", ?, 1, "JBSWY3DPEHPK3PXP")')->execute(['__ci_' . $role . $tag, $role]);
    $uid = (int)db()->lastInsertId();
    $U[$role] = ['user_id' => $uid, 'username' => '__ci_' . $role . $tag, 'role' => $role, 'session_version' => 0, 'twofa_verified' => true,
                 'login_time' => time(), 'last_activity' => time(), 'last_regenerated' => time(), 'csrf_token' => str_repeat('v', 64)];
}
$sc = call_endpoint('security_center.php', ['method' => 'GET', 'session' => $U['admin']]);
T::ok($sc['status'] === 200 && str_contains($sc['body'], '2 known exploited'), 'Security Center: known exploited CVEs per firewall');
$page = call_endpoint('firewall_details.php', ['method' => 'GET', 'session' => $U['admin'], 'get' => ['id' => $a]]);
T::ok($page['status'] === 200 && str_contains($page['body'], '2 known exploited') && str_contains($page['body'], 'EPSS 94%'), 'firewall_details.php shows the exploitation data');

$_SESSION = $U['admin'];
if (function_exists('scope_reset_cache')) { scope_reset_cache(); }
$out = dashboard_provider_sec_vulnerable_packages(new DashCtx([], $U['admin']['user_id']), ['rows' => 500], [], []);
$by = [];
$order = [];
foreach ($out['rows'] as $row) { $by[$row['cells']['fw']['text']] = $row['cells']; $order[] = $row['cells']['fw']['text']; }
T::ok(str_contains($by["__ci_{$tag}_a.example"]['state']['text'] ?? '', '2 known exploited'), 'dashboard widget: known exploited count');
$ia = array_search("__ci_{$tag}_a.example", $order, true);
$ib = array_search("__ci_{$tag}_b.example", $order, true);
T::ok($ia !== false && $ib !== false && $ia < $ib, 'dashboard widget: known exploited firewalls sort before the rest');
$_SESSION = [];

$api = papi_firewall_vulns(['id' => $a]);
T::ok($api['known_exploited_count'] === 2 && abs($api['max_epss'] - 0.9421) < 1e-6, 'API: known_exploited_count and max_epss');
$curl = array_values(array_filter($api['packages'], fn($p) => $p['package'] === 'curl'))[0]['issues'][0]['exploitation'];
T::ok($curl[0]['cve'] === 'CVE-2099-10001' && $curl[0]['known_exploited'] === true && $curl[0]['kev_ransomware'] === true && $curl[0]['kev_date_added'] === '2099-01-01',
      'API: per-CVE KEV fields');
T::ok($curl[1]['known_exploited'] === false && $curl[1]['kev_ransomware'] === null && abs($curl[1]['epss'] - 0.0123) < 1e-6, 'API: per-CVE EPSS without KEV');

// ---------------------------------------------------------------------------------------------------------------------
T::group('Alert condition: opt-in');
T::ok(isset(ALERT_TYPES['security.known_exploited']) && ALERT_TYPES['security.known_exploited']['severity'] === 'critical'
      && isset(alert_policy_catalogue()['security.known_exploited']), 'a known, configurable, critical condition');
T::ok(alert_policy_is_opt_in('security.known_exploited'), 'opt-in: silent until a threshold is set');
$runEval = function () use ($a): array {
    $o = [];
    exec('DB_NAME=' . escapeshellarg((string)getenv('DB_NAME')) . ' ' . escapeshellarg(PHP_BINARY) . ' ' . escapeshellarg(TEST_ROOT . '/cron/evaluate_alerts.php') . ' --dry-run 2>&1', $o);
    return array_values(array_filter($o, fn($l) => str_contains($l, 'security.known_exploited') && str_contains($l, "fw={$a} ")));
};
T::eq([], $runEval(), 'no threshold: nothing raised although two CVEs are known exploited');
alert_policy_set('security.known_exploited', $a, '', true, '1', 'test');
$lines = $runEval();
T::ok((bool)array_filter($lines, fn($l) => str_contains($l, 'RAISE') && str_contains($l, '2 known exploited vulnerabilities')), 'threshold 1: raised (' . implode(' | ', $lines) . ')');
alert_policy_set('security.known_exploited', $a, '', true, '3', 'test');
T::ok(!array_filter($runEval(), fn($l) => str_contains($l, 'RAISE')), 'threshold 3: not raised');
alert_policy_clear('security.known_exploited', $a, '');

// ---------------------------------------------------------------------------------------------------------------------
T::group('CI dependency audit marks');
$bin = "{$TMP}/bin";
@mkdir($bin, 0700, true);
file_put_contents("{$bin}/composer", "#!/bin/sh\ncat <<'J'\n" . '{"advisories": {"vendor/pkg": [{"title": "RCE", "cve": "CVE-2099-10001", "affectedVersions": "<2"}], "vendor/other": [{"title": "XSS", "cve": "CVE-2099-10003", "affectedVersions": "<3"}]}, "abandoned": []}' . "\nJ\nexit 1\n");
file_put_contents("{$bin}/npm", "#!/bin/sh\ncat <<'J'\n" . '{"vulnerabilities": {}, "metadata": {"vulnerabilities": {"total": 0}}}' . "\nJ\nexit 0\n");
chmod("{$bin}/composer", 0700); chmod("{$bin}/npm", 0700);
file_put_contents("{$TMP}/kev.json", $kevJson(600, $KEV));
file_put_contents("{$TMP}/epss.csv.gz", $epssCsv(100000, $EPSS));
$audit = function (array $env) use ($bin) {
    $pre = 'PATH=' . escapeshellarg($bin) . ':/usr/bin:/bin';
    foreach ($env as $k => $v) { $pre .= ' ' . $k . '=' . escapeshellarg($v); }
    $o = []; $rc = 0;
    exec($pre . ' ' . escapeshellarg(PHP_BINARY) . ' ' . escapeshellarg(TEST_ROOT . '/scripts/ci/dependency_audit.php') . ' --json 2>&1', $o, $rc);
    return [$rc, json_decode(implode("\n", $o), true), implode("\n", $o)];
};
[$rc, $j, $raw] = $audit(['CVE_INTEL_KEV_FILE' => "{$TMP}/kev.json", 'CVE_INTEL_EPSS_FILE' => "{$TMP}/epss.csv.gz"]);
$f = $j['results'][0]['findings'] ?? [];
T::eq(1, $rc, 'findings still exit 1');
T::ok(str_contains($f[0] ?? '', 'CVE-2099-10001') && str_contains($f[0], '[KEV, EPSS 94%]'), 'a known exploited finding is marked [KEV, EPSS 94%] (' . ($f[0] ?? $raw) . ')');
T::ok(str_contains($f[1] ?? '', '[EPSS 1.2%]') && !str_contains($f[1], 'KEV'), 'an EPSS-only finding is marked with its score');
T::ok(($j['exploitation']['status'] ?? '') === 'ok' && ($j['exploitation']['known_exploited'] ?? []) === ['CVE-2099-10001'], 'the report lists the known exploited CVEs');
[$rc, $j] = $audit(['CVE_INTEL_KEV_FILE' => "{$TMP}/missing.json", 'CVE_INTEL_EPSS_FILE' => "{$TMP}/missing.gz"]);
T::ok($rc === 1 && ($j['exploitation']['status'] ?? '') === 'unavailable' && !str_contains(json_encode($j['results']), '[KEV'),
      'data unavailable: findings are listed unmarked, the lookup is reported as not run, the exit code is unchanged');

unset($GLOBALS['CVE_INTEL_FETCH']);
exit(T::summary());
