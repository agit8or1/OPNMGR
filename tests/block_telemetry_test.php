<?php
/**
 * Blocked-connection telemetry (3.107.0, agent 1.9.0), against the disposable database.
 *
 * Proves, for the agent collector (the real health_collect.py, run against fake rules.debug, pfctl output and filter
 * log): only block rules carrying an OPNManager marker are reported; pf counters of a rule loaded on several
 * interfaces are summed; logged blocks give remote addresses (source for inbound rules, destination for outbound)
 * and inbound destination ports, IPv4 and IPv6; passes and other rules are ignored; the log position persists, so
 * the next run counts only new lines, and a rotated log is read from the start; without rules.debug the section is
 * omitted (unknown). For the manager: the first report only sets the counter baseline; later reports add the
 * increase, and a counter reset (rule reload) adds the new value; hits, addresses and ports are stored and bad
 * entries are refused; rules are classified by their template component; countries are resolved in one pass from
 * the active DB-IP dataset; the dashboard, Security overview and security report show the figures, and firewalls
 * whose agent does not report are "not measured", never zero; retention covers the new tables.
 *
 *   DB_NAME=opnsense_fw_test php tests/block_telemetry_test.php
 */

require_once __DIR__ . '/bootstrap.php';
require_once TEST_ROOT . '/inc/bootstrap_agent.php';
require_once TEST_ROOT . '/inc/audit.php';
require_once TEST_ROOT . '/inc/scope.php';
require_once TEST_ROOT . '/inc/policy/policy.php';
require_once TEST_ROOT . '/inc/firewall_health.php';
require_once TEST_ROOT . '/inc/security/telemetry.php';
require_once TEST_ROOT . '/inc/reports/jobs.php';

if (strpos((string)db()->query('SELECT DATABASE()')->fetchColumn(), 'opnsense_fw_test') !== 0) {
    fwrite(STDERR, "Refusing: not connected to a test database\n");
    exit(2);
}

$tag = '__btel' . bin2hex(random_bytes(2));
$TMP = sys_get_temp_dir() . '/opnmgr-btel-' . getmypid();
@mkdir($TMP, 0700, true);
$made = ['fw' => [], 'cust' => [], 'tpl' => [], 'geo' => [], 'users' => []];
register_shutdown_function(function () use (&$made, $TMP) {
    foreach ($made['fw'] as $f) {
        foreach (['firewall_block_counters', 'firewall_block_daily', 'firewall_block_sources', 'firewall_block_ports'] as $t) { db()->exec("DELETE FROM {$t} WHERE firewall_id = {$f}"); }
        db()->exec("DELETE FROM firewalls WHERE id = {$f}");
    }
    foreach ($made['tpl'] as $t) { db()->exec("DELETE FROM policy_template_revisions WHERE template_id = {$t}"); db()->exec("DELETE FROM policy_templates WHERE id = {$t}"); }
    foreach ($made['geo'] as $g) { db()->exec("DELETE FROM security_geo_datasets WHERE id = {$g}"); }
    foreach ($made['cust'] as $c) { db()->exec("DELETE FROM reports WHERE customer_id = {$c}"); db()->exec("DELETE FROM customers WHERE id = {$c}"); }
    foreach ($made['users'] as $u) { db()->exec("DELETE FROM users WHERE id = {$u}"); }
    exec('rm -rf ' . escapeshellarg($TMP));
});

// --- agent collector -------------------------------------------------------------------------------------------
T::group('Agent collector (health_collect.py)');
$py = trim((string)shell_exec('command -v python3'));
$collector = TEST_ROOT . '/plugin/os-opnmanager-agent/src/opnsense/scripts/OPNsense/OPNManagerAgent/health_collect.py';
file_put_contents("{$TMP}/rules.debug", implode("\n", [
    'pass in quick on lo0 all label "aaaa"',
    'block in log quick on igc0 inet from {<OPNMGR_REP>} to {any} label "L1" # Security Center IP reputation: block inbound [opnmgr:tpl=77:obj=rep__in]',
    'block in log quick on igc1 inet from {<OPNMGR_REP>} to {any} label "L1" # Security Center IP reputation: block inbound [opnmgr:tpl=77:obj=rep__in]',
    'block in log quick on igc1 inet from {any} to {<OPNMGR_REP>} label "L2" # Security Center IP reputation: block outbound [opnmgr:tpl=77:obj=rep__out]',
    'block in log quick on igc0 inet from {any} to {any} port 23 label "L3" # my own rule',
    'pass in quick on igc1 inet from {any} to {any} label "L4" # managed pass [opnmgr:tpl=77:obj=allow_x]',
]) . "\n");
file_put_contents("{$TMP}/pfctl.txt", implode("\n", [
    '@0 pass in quick on lo0 all label "aaaa"', '  [ Evaluations: 5 Packets: 5 Bytes: 5 States: 0 ]',
    '@10 block drop in log quick on igc0 inet from <OPNMGR_REP> to any label "L1"', '  [ Evaluations: 900 Packets: 10 Bytes: 600 States: 0 ]', '  [ Inserted: uid 0 pid 1 State Creations: 0 ]',
    '@11 block drop in log quick on igc1 inet from <OPNMGR_REP> to any label "L1"', '  [ Evaluations: 800 Packets: 5 Bytes: 300 States: 0 ]',
    '@12 block drop in log quick on igc1 inet from any to <OPNMGR_REP> label "L2"', '  [ Evaluations: 700 Packets: 2 Bytes: 120 States: 0 ]',
    '@13 block drop in log quick on igc0 proto tcp from any to any port = telnet label "L3"', '  [ Evaluations: 99 Packets: 99 Bytes: 9900 States: 0 ]',
]) . "\n");
$v4 = fn(string $rid, string $act, string $src, string $dst, string $proto, string $dport) => sprintf('<134>1 2026-12-13T10:00:00-05:00 fw.example filterlog 61234 - [meta sequenceId="5"] 85,,,%s,igc0,match,%s,in,4,0x0,,64,1234,0,DF,%s,%s,60,%s,%s,51515,%s,0,S,1,,64240,,mss', $rid, $act, $proto === 'tcp' ? '6' : '17', $proto, $src, $dst, $dport);
$v6 = fn(string $rid, string $src, string $dst, string $dport) => sprintf('<134>1 2026-12-13T10:00:01-05:00 fw.example filterlog 61234 - [meta sequenceId="6"] 85,,,%s,igc0,match,block,in,6,0x00,0x00000,64,udp,17,40,%s,%s,5353,%s,40', $rid, $src, $dst, $dport);
$log = [$v4('L1', 'block', '203.0.113.5', '198.51.100.1', 'tcp', '3389'), $v4('L1', 'block', '203.0.113.5', '198.51.100.1', 'tcp', '3389'), $v4('L1', 'block', '203.0.113.5', '198.51.100.1', 'tcp', '3389'),
        $v6('L1', '2001:db8::5', '2001:db8::1', '53'),
        $v4('L2', 'block', '192.168.1.10', '198.51.100.66', 'tcp', '443'), $v4('L2', 'block', '192.168.1.11', '198.51.100.66', 'tcp', '443'),
        $v4('L3', 'block', '203.0.113.9', '198.51.100.1', 'tcp', '23'), $v4('L1', 'pass', '203.0.113.7', '198.51.100.1', 'tcp', '80'), 'garbage line'];
file_put_contents("{$TMP}/filter.log", implode("\n", $log) . "\n");
$harness = <<<PY
import importlib.util, json, sys
spec = importlib.util.spec_from_file_location("hc", sys.argv[1]); hc = importlib.util.module_from_spec(spec); spec.loader.exec_module(hc)
d = sys.argv[2]
hc.RULES_DEBUG = sys.argv[3] if len(sys.argv) > 3 else d + "/rules.debug"
hc.FILTER_LOG = d + "/filter.log"; hc.BLOCK_STATE = d + "/state/blocks_state.json"
real_run = hc.run
hc.run = lambda cmd, timeout=10: open(d + "/pfctl.txt").read() if cmd[0].endswith("pfctl") else real_run(cmd, timeout)
print(json.dumps(hc.collect_blocks()))
PY;
file_put_contents("{$TMP}/harness.py", $harness);
$runPy = fn(?string $rules = null) => json_decode((string)shell_exec(escapeshellarg($py) . ' -I ' . escapeshellarg("{$TMP}/harness.py") . ' ' . escapeshellarg($collector) . ' '
                                         . escapeshellarg($TMP) . ($rules !== null ? ' ' . escapeshellarg($rules) : '') . ' 2>&1'), true);
if ($py === '') {
    T::ok(false, 'python3 is available (needed to run the agent collector)');
} else {
    $b = $runPy();
    $rules = []; foreach ((array)($b['rules'] ?? []) as $r) { $rules[$r['label']] = $r; }
    T::ok(isset($rules['L1']) && $rules['L1']['packets'] === 15 && $rules['L1']['bytes'] === 900 && $rules['L1']['tpl'] === 77 && $rules['L1']['obj'] === 'rep__in',
          'a managed rule loaded on two interfaces: counters summed (15 packets, 900 bytes)');
    T::ok(isset($rules['L2']) && $rules['L2']['packets'] === 2, 'the outbound managed rule is reported');
    T::ok(!isset($rules['L3']) && !isset($rules['L4']) && !isset($rules['aaaa']), 'unmanaged rules and managed pass rules are not reported');
    $rem = []; foreach ((array)($b['remotes'] ?? []) as $r) { $rem[$r['address']] = $r; }
    T::ok(($rem['203.0.113.5']['hits'] ?? 0) === 3 && $rem['203.0.113.5']['direction'] === 'in', 'inbound: the source address, with its count (3)');
    T::ok(($rem['2001:db8::5']['hits'] ?? 0) === 1, 'IPv6 log lines are parsed');
    T::ok(($rem['198.51.100.66']['hits'] ?? 0) === 2 && $rem['198.51.100.66']['direction'] === 'out' && !isset($rem['192.168.1.10']), 'outbound: the listed destination, not the internal client');
    T::ok(!isset($rem['203.0.113.9']) && !isset($rem['203.0.113.7']), 'blocks by other rules and passes are ignored');
    $ports = []; foreach ((array)($b['ports'] ?? []) as $p) { $ports[$p['proto'] . '/' . $p['port']] = $p['hits']; }
    T::ok(($ports['tcp/3389'] ?? 0) === 3 && ($ports['udp/53'] ?? 0) === 1 && !isset($ports['tcp/443']), 'inbound destination ports are counted; outbound ports are not');
    T::ok(is_file("{$TMP}/state/blocks_state.json"), 'the log position is kept in a state file');
    $b2 = $runPy();
    T::ok(($b2['remotes'] ?? null) === [] && ($b2['rules'][0]['packets'] ?? null) !== null, 'the next run counts no old log lines again (counters are still reported)');
    file_put_contents("{$TMP}/filter.log", $v4('L1', 'block', '203.0.113.8', '198.51.100.1', 'tcp', '22') . "\n", FILE_APPEND);
    $b3 = $runPy();
    T::ok(count($b3['remotes'] ?? []) === 1 && $b3['remotes'][0]['address'] === '203.0.113.8', 'a new line is counted once');
    unlink("{$TMP}/filter.log");
    file_put_contents("{$TMP}/filter.log", $v4('L1', 'block', '203.0.113.20', '198.51.100.1', 'tcp', '22') . "\n");
    $b4 = $runPy();
    T::ok(count($b4['remotes'] ?? []) === 1 && $b4['remotes'][0]['address'] === '203.0.113.20', 'a rotated log (new file) is read from its start');
    T::ok($runPy("{$TMP}/missing.debug") === null, 'without rules.debug the section is unknown (omitted, not empty)');
}

// --- ingest --------------------------------------------------------------------------------------------------------
T::group('Ingest');
db()->prepare('INSERT INTO customers (name, timezone) VALUES (?, "UTC")')->execute(["{$tag} Customer"]);
$cust = $made['cust'][] = (int)db()->lastInsertId();
foreach (['a', 'b'] as $n) {
    db()->prepare("INSERT INTO firewalls (hostname, ip_address, hardware_id, status, customer_id, enrolled_at) VALUES (?, '198.51.100.30', ?, 'online', ?, '2026-01-01')")
        ->execute(["{$tag}-{$n}", bin2hex(random_bytes(8)), $cust]);
    $made['fw'][] = $FW[$n] = (int)db()->lastInsertId();
}
$fw = $FW['a'];
db()->prepare("INSERT INTO policy_templates (name, description, created_by) VALUES (?, '', 'test')")->execute(["{$tag} rep"]);
$tpl = $made['tpl'][] = (int)db()->lastInsertId();
$rc = json_encode(['components' => [['key' => 'rep', 'type' => 'ip_reputation'], ['key' => 'sp_emergency', 'type' => 'emergency_table'], ['key' => 'sp_legacy_block', 'type' => 'filter_rule']]]);
db()->prepare("INSERT INTO policy_template_revisions (template_id, revision, status, content, content_hash, created_by) VALUES (?, 1, 'published', ?, ?, 'test')")->execute([$tpl, $rc, hash('sha256', $rc)]);
$daily = fn() => (int)db()->query("SELECT COALESCE(SUM(packets),0) FROM firewall_block_daily WHERE firewall_id = {$fw}")->fetchColumn();
$report = fn(int $pk, array $extra = []) => health_ingest($fw, ['blocks' => array_merge(['rules' => [['tpl' => $tpl, 'obj' => 'rep__in', 'label' => 'L1', 'packets' => $pk, 'bytes' => $pk * 60]]], $extra)]);
$st = $report(100);
T::ok(($st['blocks'] ?? 0) === 1 && $daily() === 0, 'the first report only sets the baseline (earlier blocks are not attributed to today)');
T::ok(db()->query("SELECT block_telemetry_at FROM firewalls WHERE id = {$fw}")->fetchColumn() !== null, 'the firewall is marked as reporting');
$report(130);
T::eq(30, $daily(), 'the next report adds the increase (30)');
$report(12);
T::eq(42, $daily(), 'a counter reset (rules reloaded) adds the new value (12)');
$report(12);
T::eq(42, $daily(), 'no change, nothing added');
$report(20, ['hits' => [['tpl' => $tpl, 'obj' => 'rep__in', 'hits' => 5]],
             'remotes' => [['tpl' => $tpl, 'obj' => 'rep__in', 'address' => '203.0.113.5', 'hits' => 3, 'direction' => 'in'],
                           ['tpl' => $tpl, 'obj' => 'rep__in', 'address' => 'not-an-ip', 'hits' => 3],
                           ['tpl' => $tpl, 'obj' => 'BAD KEY', 'address' => '203.0.113.6', 'hits' => 3],
                           ['tpl' => $tpl, 'obj' => 'rep__out', 'address' => '2001:DB8:0::5', 'hits' => 1, 'direction' => 'out']],
             'ports' => [['tpl' => $tpl, 'obj' => 'rep__in', 'proto' => 'tcp', 'port' => 3389, 'hits' => 3], ['tpl' => $tpl, 'obj' => 'rep__in', 'proto' => 'icmp', 'port' => 0, 'hits' => 3]]]);
$addrs = db()->query("SELECT address, direction, hits FROM firewall_block_sources WHERE firewall_id = {$fw} ORDER BY address")->fetchAll(PDO::FETCH_ASSOC);
T::ok($addrs == [['address' => '2001:db8::5', 'direction' => 'out', 'hits' => 1], ['address' => '203.0.113.5', 'direction' => 'in', 'hits' => 3]], 'addresses stored (IPv6 canonicalised); bad addresses and keys refused');
T::eq(1, (int)db()->query("SELECT COUNT(*) FROM firewall_block_ports WHERE firewall_id = {$fw}")->fetchColumn(), 'ports stored; invalid ones refused');
T::eq(5, (int)db()->query("SELECT SUM(log_hits) FROM firewall_block_daily WHERE firewall_id = {$fw}")->fetchColumn(), 'logged hits stored');
health_ingest($fw, ['blocks' => ['rules' => [['tpl' => $tpl, 'obj' => 'sp_emergency__in', 'packets' => 0], ['tpl' => $tpl, 'obj' => 'sp_legacy_block', 'packets' => 0]]]]);
health_ingest($fw, ['blocks' => ['rules' => [['tpl' => $tpl, 'obj' => 'sp_emergency__in', 'packets' => 7], ['tpl' => $tpl, 'obj' => 'sp_legacy_block', 'packets' => 4]]]]);
$k = security_block_kinds([[$tpl, 'rep__in'], [$tpl, 'sp_emergency__in'], [$tpl, 'sp_legacy_block'], [999999, 'x']]);
T::eq(['ip_reputation', 'emergency_table', 'rule', 'rule'], array_values($k), 'rules are classified by their template component');

T::group('Countries');
$geo = $made['geo'][] = (function () {
    $data = gzcompress("192.0.2.0,192.0.2.255,US\n203.0.113.0,203.0.113.255,NL\n2001:db8::,2001:db8:ffff:ffff:ffff:ffff:ffff:ffff,DE\n", 6);
    db()->prepare("INSERT INTO security_geo_datasets (provider_id, version, status, ranges, ipv4_ranges, ipv6_ranges, unresolved, countries, sha256, data, source_month, fetched_at, activated_at)
                   VALUES (0, 999, 'active', 3, 2, 1, 0, 'US,NL,DE', ?, ?, '2026-12', NOW(), NOW())")->execute([hash('sha256', $data), $data]);
    return (int)db()->lastInsertId();
})();
$cc = security_block_countries_of(['203.0.113.5', '2001:db8::5', '198.51.100.9']);
T::ok($cc == ['203.0.113.5' => 'NL', '2001:db8::5' => 'DE'], 'one pass resolves IPv4 and IPv6; unknown addresses are left out: ' . json_encode($cc));
security_block_enrich_countries();
T::eq(['NL', 'DE'], array_values(db()->query("SELECT country FROM firewall_block_sources WHERE firewall_id = {$fw} ORDER BY address DESC")->fetchAll(PDO::FETCH_COLUMN)), 'the cron step stores the countries');

T::group('Summaries, dashboard, report');
$today = date('Y-m-d');
$sum = security_block_summary([$FW['a'], $FW['b']], $today, $today, 10, true);
T::ok($sum['reporting'] === [$FW['a']] && $sum['not_reporting'] === [$FW['b']], 'reporting and not-reporting firewalls are told apart');
T::eq(42 + 8 + 7 + 4, $sum['packets'], 'packets blocked today across rules');
T::ok(($sum['by_kind']['ip_reputation'] ?? 0) === 50 && ($sum['by_kind']['emergency_table'] ?? 0) === 7 && ($sum['by_kind']['rule'] ?? 0) === 4, 'by protection');
T::ok(($sum['remotes'][0]['address'] ?? '') === '203.0.113.5' && $sum['remotes'][0]['country'] === 'NL' && ($sum['countries']['NL'] ?? 0) === 3, 'top addresses with countries, and top countries');
T::ok(($sum['ports'][0]['service'] ?? '') === 'RDP', 'top ports with the service name');
$none = security_block_summary([], $today, $today, 10, true);
T::ok(array_keys($none) === array_keys($sum) && $none['countries'] === [] && $none['unique_remotes'] === 0,
      'no firewalls: the same keys as a full summary (countries and unique_remotes were missing)');
$dash = security_block_dashboard([$FW['a'], $FW['b']], 7, 'ports');
T::ok($dash['reporting'] === 1 && $dash['packets'] === 61 && ($dash['top'][0]['key'] ?? '') === 'tcp/3389', 'dashboard figures (3 queries)');
T::eq(0, security_block_dashboard([$FW['b']], 7)['reporting'], 'a firewall whose agent does not report: not measured');
db()->exec('UPDATE firewall_block_daily SET day = DATE_SUB(day, INTERVAL 1 DAY) WHERE firewall_id = ' . $fw);
db()->exec('UPDATE firewall_block_sources SET day = DATE_SUB(day, INTERVAL 1 DAY) WHERE firewall_id = ' . $fw);
db()->exec('UPDATE firewall_block_ports SET day = DATE_SUB(day, INTERVAL 1 DAY) WHERE firewall_id = ' . $fw);
$params = ['report_type' => 'customer', 'scope_id' => $cust, 'period' => ['start' => strtotime('-3 days 00:00'), 'end' => strtotime('today 00:00'), 'timezone' => 'UTC', 'label' => 't'],
           'sections' => report_section_preset('security')];
$snap = report_collect($params, time());
$pr = $snap['security']['security_protection'];
T::ok($pr['blocked_connections'] === 61 && $pr['per_firewall'][$FW['a']]['blocked_packets'] === 61 && $pr['per_firewall'][$FW['b']]['blocked_packets'] === null, 'report: packets per firewall; the non-reporting one is null');
$html = report_render_html($snap, ['name' => 'T', 'logo' => '']);
T::ok(str_contains($html, '<h3>Blocked traffic</h3>') && str_contains($html, '203.0.113.5') && str_contains($html, 'tcp/3389') && str_contains($html, 'not measured')
      && str_contains($html, '1 firewall(s) do not report blocked traffic yet'), 'report HTML: blocked traffic, addresses, ports, and which firewalls are not measured');
T::ok(str_contains(report_render_csv($snap), 'security_blocked,' . "{$tag}-a,packets"), 'report CSV carries the figures');
db()->prepare('INSERT INTO users (username, password, role, is_active, totp_secret) VALUES (?, "x", "admin", 1, "enc:v1:test-fixture-enrolled")')->execute(["{$tag}_admin"]);
$uid = $made['users'][] = (int)db()->lastInsertId();
$sess = ['user_id' => $uid, 'username' => "{$tag}_admin", 'role' => 'admin', 'session_version' => 0, 'twofa_verified' => true, 'login_time' => time(), 'last_activity' => time(), 'last_regenerated' => time(), 'csrf_token' => str_repeat('b', 64)];
$r = call_endpoint('security_center.php', ['method' => 'GET', 'session' => $sess]);
T::ok($r['status'] === 200 && str_contains($r['body'], 'Blocked in the last 7 days'), 'the Security overview shows the blocked tile');
$src = (string)file_get_contents(TEST_ROOT . '/cron/prune_telemetry.php');
T::ok(str_contains($src, "'firewall_block_daily'") && str_contains($src, "'firewall_block_sources'") && str_contains($src, "'firewall_block_ports'"), 'retention covers the new tables');

exit(T::summary());
