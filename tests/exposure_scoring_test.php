<?php
/**
 * Internet exposure and risk scoring (3.99.0), against the disposable database and the sanitized OPNsense 26.7
 * fixtures. No firewall is contacted and nothing is scanned.
 *
 * Proves: the configuration checks on real configurations (published services, sensitive ports, management reachable
 * from the internet, ICMP-only rules not counted, restricted and disabled forwards not counted); a deterministic score
 * built from documented weights; bands; unknown checks counted as risk, with coverage and confidence; configurable
 * weights and unknown share; accepted risks with expiry; history and trend; customer scope; pages and report.
 *
 *   DB_NAME=opnsense_fw_test php tests/exposure_scoring_test.php
 */

require_once __DIR__ . '/bootstrap.php';
require_once TEST_ROOT . '/inc/bootstrap_agent.php';
require_once TEST_ROOT . '/inc/auth.php';
require_once TEST_ROOT . '/inc/permissions.php';
require_once TEST_ROOT . '/inc/security/exposure.php';

if (strpos((string)db()->query('SELECT DATABASE()')->fetchColumn(), 'opnsense_fw_test') !== 0) {
    fwrite(STDERR, "Refusing: not connected to a test database\n");
    exit(2);
}
$FIX = TEST_ROOT . '/tests/fixtures/configs';
$TMP = sys_get_temp_dir() . '/opnmgr-ex-' . getmypid();
@mkdir($TMP, 0700, true);
$FWS = [];
$CUST = [];
$saved = db()->query("SELECT name, value FROM settings WHERE name IN ('exposure_weights','exposure_unknown_share')")->fetchAll(PDO::FETCH_KEY_PAIR);
$U = [];
foreach (['admin', 'technician', 'readonly'] as $role) {
    db()->prepare('INSERT INTO users (username, password, role, is_active, totp_secret) VALUES (?, "x", ?, 1, "JBSWY3DPEHPK3PXP")')->execute(['__ex_' . $role . bin2hex(random_bytes(3)), $role]);
    $uid = (int)db()->lastInsertId();
    $U[$role] = ['user_id' => $uid, 'username' => 'u' . $uid, 'role' => $role, 'session_version' => 0, 'twofa_verified' => true,
                 'login_time' => time(), 'last_activity' => time(), 'last_regenerated' => time(), 'csrf_token' => str_repeat('x', 64)];
}
register_shutdown_function(function () use (&$FWS, &$CUST, $TMP, $saved, $U) {
    if ($FWS) {
        $ids = implode(',', $FWS);
        foreach (['exposure_assessments', 'exposure_accepted_risks', 'backups', 'audit_log'] as $t) { db()->exec("DELETE FROM {$t} WHERE firewall_id IN ({$ids})"); }
        db()->exec("DELETE FROM firewalls WHERE id IN ({$ids})");
    }
    foreach ($CUST as $c) { db()->exec("DELETE FROM user_customer_scopes WHERE customer_id = {$c}"); db()->exec("DELETE FROM customers WHERE id = {$c}"); }
    foreach ($U as $u) { db()->prepare('DELETE FROM users WHERE id = ?')->execute([$u['user_id']]); }
    foreach ($saved as $k => $v) { db()->prepare('UPDATE settings SET value = ? WHERE name = ?')->execute([$v, $k]); }
    exec('rm -rf ' . escapeshellarg($TMP));
});
function ex_customer(): int {
    global $CUST;
    db()->prepare('INSERT INTO customers (name) VALUES (?)')->execute(['__ex_' . bin2hex(random_bytes(3))]);
    return $CUST[] = (int)db()->lastInsertId();
}
function ex_fw(int $customerId, ?string $xml, array $extra = []): int {
    global $FWS, $TMP;
    $cols = array_merge(['hostname' => 'ex-' . bin2hex(random_bytes(3)), 'ip_address' => '81.2.69.90', 'hardware_id' => bin2hex(random_bytes(16)), 'status' => 'online',
             'platform_family' => 'opnsense', 'platform_os_version' => '26.7.8', 'platform_verified_at' => date('Y-m-d H:i:s'), 'customer_id' => $customerId,
             'last_checkin' => date('Y-m-d H:i:s', time() - 60), 'current_version' => '26.7.8', 'updates_available' => 0], $extra);
    db()->prepare('INSERT INTO firewalls (' . implode(',', array_keys($cols)) . ') VALUES (' . implode(',', array_fill(0, count($cols), '?')) . ')')->execute(array_values($cols));
    $id = $FWS[] = (int)db()->lastInsertId();
    if ($xml !== null) {
        $path = "{$TMP}/fw{$id}.xml";
        file_put_contents($path, $xml);
        db()->prepare('INSERT INTO backups (firewall_id, backup_file, description, backup_type, file_size, storage_path, checksum_sha256, validated, uploaded_at, created_at)
                       VALUES (?,?,?,"automated",?,?,?,1,NOW(),NOW())')->execute([$id, basename($path), 'test', strlen($xml), $path, hash('sha256', $xml)]);
    }
    return $id;
}
$keys = function (array $a): array { $k = array_column($a['findings'], 'points', 'key'); ksort($k); return $k; };

$_SESSION = $U['admin'];
db()->exec("UPDATE settings SET value = '{}' WHERE name = 'exposure_weights'");
db()->exec("UPDATE settings SET value = '50' WHERE name = 'exposure_unknown_share'");
db()->exec('UPDATE security_feed_providers SET enabled = 0');
$home = file_get_contents("{$FIX}/opnsense-26.7-home-sanitized.xml");
$edge = file_get_contents("{$FIX}/opnsense-26.7-edge-sanitized.xml");

// ---------------------------------------------------------------------------------------------------------------------
T::group('Catalog and bands');
foreach (exposure_checks() as $k => $c) {
    T::ok($c['weight'] >= 0 && $c['cap'] >= $c['weight'] && $c['title'] && $c['remediation'] && in_array($c['source'], ['config', 'controls', 'telemetry'], true),
        "check {$k} has a weight, a title and a fix");
}
T::eq(['Low', 'Low', 'Guarded', 'Elevated', 'High', 'Critical', 'Critical'], array_map('exposure_band', [0, 19, 20, 40, 60, 80, 100]), 'bands: 0-19 Low ... 80-100 Critical');

// ---------------------------------------------------------------------------------------------------------------------
T::group('Configuration checks on real configurations');
$h = exposure_config_checks($home)['results'];
T::ok($h['port_forward_any']['count'] === 1 && str_contains($h['port_forward_any']['evidence'][0], '32400'), 'home: one port forward open to any source (32400)');
T::eq(0, $h['wan_unrestricted_rule']['count'], 'home: an ICMP-only WAN rule is not "allows everything"');
T::ok($h['webgui_http']['count'] === 1 && $h['ssh_root_password']['count'] === 1 && $h['no_remote_syslog']['count'] === 1, 'home: GUI over HTTP, root SSH with password, no remote syslog');
$e = exposure_config_checks($edge)['results'];
$sens = implode(' ', $e['port_forward_sensitive']['evidence']);
// 3.103.2: Webmin (10000) and Proxmox (8006) are HTTPS consoles with their own login, published on purpose; the
// maintainer reported them as wrongly "sensitive". They count as ordinary forwards open to any source.
T::ok($e['port_forward_sensitive']['count'] === 0, 'edge: no sensitive services published (Webmin and Proxmox are ordinary forwards; FTP and SSH forwards with no passing rule are not counted)');
T::ok(str_contains(implode(' ', $e['port_forward_any']['evidence']), '10000/tcp') && str_contains(implode(' ', $e['port_forward_any']['evidence']), '8006/tcp'),
    'edge: the Webmin and Proxmox forwards are still listed, as forwards open to any source');
T::eq(35, $e['port_forward_any']['count'], 'edge: 35 forwards that a WAN rule lets in (ping-only and single-source rules open nothing)');
T::ok(exposure_port_hits('10000') === [] && exposure_port_hits('8006') === [] && exposure_port_hits('10000-20000') === [], 'Webmin and Proxmox ports are not sensitive, alone or in a range');
T::ok(exposure_port_hits('3389') === ['RDP'] && exposure_port_hits('telnet') === ['Telnet'] && exposure_port_hits('445') === ['SMB'] && exposure_port_hits('3300-3400') === ['MySQL', 'RDP'],
    'RDP, Telnet, SMB and databases still are');
T::ok($e['mgmt_exposed']['count'] === 1 && str_contains($e['mgmt_exposed']['evidence'][0], 'web GUI (port 443)') && !str_contains($e['mgmt_exposed']['evidence'][0], 'reverse proxy'),
    'edge: GUI port open to everyone; no reverse-proxy caveat, because HAProxy is installed but disabled');
// 3.101.4: false positives that reached production.
$fx = fn(string $xml) => exposure_config_checks($xml)['results'];
$plexNoRule = preg_replace('#<filter>.*?</filter>#s', '<filter/>', $home, 1);
T::eq(0, $fx($plexNoRule)['port_forward_any']['count'], 'a forward that no rule lets in exposes nothing');
$plexPass = preg_replace('#<pass/>#', '<pass>1</pass>', $plexNoRule, 1);
T::eq(1, $fx($plexPass)['port_forward_any']['count'], 'a forward with the Pass association is counted without a separate rule');
T::ok(str_contains(implode(' ', $fx($edge)['ssh_root_password']['evidence']), 'not the WAN'), 'SSH listening only inside says so');

$synthetic = '<?xml version="1.0"?><opnsense><system><webgui><protocol>https</protocol><port>8443</port></webgui></system><nat>'
    . '<rule><interface>wan</interface><protocol>tcp</protocol><source><any/></source><destination><network>wanip</network><port>3389</port></destination><target>10.0.0.5</target></rule>'
    . '<rule><interface>wan</interface><protocol>tcp</protocol><source><network>203.0.113.0/24</network></source><destination><port>3389</port></destination><target>10.0.0.6</target></rule>'
    . '<rule><disabled>1</disabled><interface>wan</interface><protocol>tcp</protocol><source><any/></source><destination><port>445</port></destination><target>10.0.0.7</target></rule>'
    . '<rule><interface>wan</interface><protocol>tcp</protocol><source><any/></source><destination><port>3380-3400</port></destination><target>10.0.0.8</target></rule>'
    . '</nat><filter><rule><type>pass</type><interface>wan</interface><source><any/></source><destination><any/></destination></rule></filter></opnsense>';
$s = exposure_config_checks($synthetic)['results'];
T::ok($s['port_forward_sensitive']['count'] === 2 && $s['port_forward_any']['count'] === 0, 'legacy layout: RDP and a port range covering RDP count; restricted and disabled forwards do not');
T::eq(1, $s['wan_unrestricted_rule']['count'], 'a WAN pass rule with any protocol, source and destination is unrestricted');

// ---------------------------------------------------------------------------------------------------------------------
T::group('Deterministic score');
$cA = ex_customer();
$fwH = ex_fw($cA, $home);
$a = exposure_assess($fwH);
// 4 (forward) + 10 (HTTP GUI) + 8 (root SSH) + 3 (syslog) + 12 (no reputation) + 5 (no profile) + 3 (emergency not ready)
T::eq(['emergency_not_ready' => 3.0, 'no_profile' => 5.0, 'no_remote_syslog' => 3.0, 'no_reputation' => 12.0, 'port_forward_any' => 4.0,
       'ssh_root_password' => 8.0, 'webgui_http' => 10.0], array_intersect_key($keys($a), array_flip(['webgui_http', 'ssh_root_password', 'port_forward_any', 'no_remote_syslog', 'no_reputation', 'no_profile', 'emergency_not_ready'])),
    'each finding contributes its documented weight');
T::eq(45, $a['score'], 'the score is the sum of contributions (45)');
T::eq('Elevated', $a['band'], 'banded Elevated');
T::ok($a['coverage_pct'] === 100 && $a['confidence'] === 'high' && !$a['unknown'], 'every check could be made: full coverage, high confidence');
T::eq($a['score'], exposure_assess($fwH)['score'], 'assessing again gives the same score');
T::ok($a['findings'][0]['points'] >= end($a['findings'])['points'], 'contributions are listed largest first');
// The edge fixture with its two console forwards (10000, 8006) turned into RDP and SMB, to exercise the sensitive cap.
$edgeSensitive = str_replace(['<port>10000</port>', '<port>8006</port>'], ['<port>3389</port>', '<port>445</port>'], $edge);
$fwE = ex_fw($cA, $edgeSensitive, ['updates_available' => 1, 'available_version' => '26.7.9', 'current_version' => '23.1.2']);
$ae = exposure_assess($fwE);
T::ok($keys($ae)['port_forward_sensitive'] === 30.0 && $keys($ae)['port_forward_any'] === 20.0 && $keys($ae)['unsupported_version'] === 20.0 && isset($keys($ae)['updates_available']),
    'counted findings stop at their cap (2 sensitive (RDP, SMB): 30, 33 others: 20); an old major release is unsupported');
T::eq(100, $ae['score'], 'the score is capped at 100');
T::eq('Critical', $ae['band'], 'banded Critical');

// ---------------------------------------------------------------------------------------------------------------------
T::group('Unknown is never safe');
$fwN = ex_fw($cA, null, ['last_checkin' => date('Y-m-d H:i:s', time() - 3 * 86400)]);
$an = exposure_assess($fwN);
$unk = array_column($an['unknown'], 'key');
T::ok(in_array('mgmt_exposed', $unk, true) && in_array('updates_available', $unk, true) && in_array('backup_stale', $unk, true), 'without a backup or a recent check-in those checks are not assessed');
T::ok($an['score'] > 20 && $an['coverage_pct'] < 60 && $an['confidence'] === 'low', "unassessed checks add risk ({$an['score']}), coverage {$an['coverage_pct']}%, low confidence");
db()->exec("UPDATE settings SET value = '0' WHERE name = 'exposure_unknown_share'");
T::ok(exposure_assess($fwN)['score'] < $an['score'], 'the unknown share is configurable');
db()->exec("UPDATE settings SET value = '50' WHERE name = 'exposure_unknown_share'");

// ---------------------------------------------------------------------------------------------------------------------
T::group('Weights and accepted risks');
exposure_set_weights(['webgui_http' => 30, 'no_profile' => 0], 50);
$aw = exposure_assess($fwH);
T::ok($keys($aw)['webgui_http'] === 30.0 && !isset($keys($aw)['no_profile']) && $aw['score'] === 45 + 20 - 5, 'weights can be changed by administrators (and audited)');
exposure_set_weights([], 50);
T::ok(!exposure_accept($fwH, 'webgui_http', 'x', 'me', null)['ok'] && !exposure_accept($fwH, 'bogus', 'long enough', 'me', null)['ok'], 'acceptance needs a reason, an owner and a known finding');
T::ok(exposure_accept($fwH, 'webgui_http', 'Internal-only GUI behind a VPN concentrator', 'Ops', date('Y-m-d', time() + 30 * 86400))['ok'], 'a risk can be accepted with an expiry');
$aa = exposure_assess($fwH);
T::ok(!isset($keys($aa)['webgui_http']) && $aa['accepted'][0]['key'] === 'webgui_http' && $aa['score'] === 35, 'an accepted risk is listed but does not count (45 -> 35)');
db()->exec("UPDATE exposure_accepted_risks SET expires_at = DATE_SUB(NOW(), INTERVAL 1 DAY) WHERE firewall_id = {$fwH}");
T::eq(45, exposure_assess($fwH)['score'], 'once the acceptance expires the risk counts again');
exposure_accept($fwH, 'ssh_root_password', 'Temporary during migration', 'Ops', null);
$rid = (int)db()->query("SELECT MAX(id) FROM exposure_accepted_risks WHERE firewall_id = {$fwH}")->fetchColumn();
T::ok(exposure_accept_revoke($rid)['ok'] && exposure_assess($fwH)['score'] === 45, 'an acceptance can be withdrawn');

// ---------------------------------------------------------------------------------------------------------------------
T::group('History, trend and scope');
db()->prepare("INSERT INTO exposure_assessments (firewall_id, score, band, coverage_pct, confidence, findings, computed_at) VALUES (?, 60, 'High', 100, 'high', '{}', DATE_SUB(NOW(), INTERVAL 8 DAY))")->execute([$fwH]);
exposure_store($fwH);
exposure_store($fwE);
$fleet = array_column(exposure_fleet($cA), null, 'id');
T::ok((int)$fleet[$fwH]['score'] === 45 && (int)$fleet[$fwH]['score_7d'] === 60, 'the fleet view has the latest score and the one from a week before (trend 60 -> 45)');
T::eq(2, count(exposure_history($fwH)), 'history keeps every assessment');
T::eq($fwE, (int)array_values(exposure_fleet($cA))[0]['id'], 'highest risk first');
$cB = ex_customer();
$fwB = ex_fw($cB, $home);
db()->prepare('INSERT INTO user_customer_scopes (user_id, customer_id) VALUES (?, ?)')->execute([$U['technician']['user_id'], $cA]);
$_SESSION = $U['technician'];
T::ok(!in_array($fwB, array_column(exposure_fleet(), 'id'), true), "a technician does not see another customer's firewalls");
$_SESSION = $U['admin'];

// ---------------------------------------------------------------------------------------------------------------------
T::group('Pages and permissions');
$r = call_endpoint('security_exposure.php', ['method' => 'GET', 'session' => $U['readonly'], 'get' => ['customer' => $cA]]);
T::ok($r['status'] === 200 && str_contains($r['body'], 'Exposure and risk') && str_contains($r['body'], 'Critical') && !str_contains($r['body'], 'Assess now'), 'read-only users see scores but cannot reassess');
$r = call_endpoint('security_exposure.php', ['method' => 'GET', 'session' => $U['admin'], 'get' => ['firewall' => $fwH]]);
T::ok(str_contains($r['body'], 'What adds to the score') && str_contains($r['body'], 'Accept this risk') && str_contains($r['body'], 'If all fixed'), 'the firewall page shows contributions, fixes and acceptance');
$r = call_endpoint('security_exposure.php', ['method' => 'GET', 'session' => $U['technician'], 'get' => ['firewall' => $fwB]]);
T::ok($r['status'] !== 200 || !str_contains($r['body'], 'What adds to the score'), "a technician cannot open another customer's firewall");
$n = (int)db()->query('SELECT COUNT(*) FROM exposure_accepted_risks')->fetchColumn();
call_endpoint('security_exposure.php', ['method' => 'POST', 'session' => $U['readonly'], 'get' => ['firewall' => $fwH],
    'post' => ['csrf' => str_repeat('x', 64), 'action' => 'accept', 'finding' => 'webgui_http', 'reason' => 'readonly try', 'owner' => 'x']]);
T::eq($n, (int)db()->query('SELECT COUNT(*) FROM exposure_accepted_risks')->fetchColumn(), 'a read-only user cannot accept a risk');
call_endpoint('security_exposure.php', ['method' => 'POST', 'session' => $U['technician'], 'get' => ['weights' => '1'], 'post' => ['csrf' => str_repeat('x', 64), 'action' => 'weights', 'w' => ['webgui_http' => 99]]]);
T::ok(!str_contains((string)db()->query("SELECT value FROM settings WHERE name = 'exposure_weights'")->fetchColumn(), '99'), 'a technician cannot change the weights');
$rep = call_endpoint('security_exposure_report.php', ['method' => 'GET', 'session' => $U['admin'], 'get' => ['customer' => $cA]]);
T::ok($rep['status'] === 200 && str_contains($rep['body'], 'Recommended next steps') && str_contains($rep['body'], 'Estimated improvement'), 'the customer report renders with next steps');
T::ok(call_endpoint('security_exposure_report.php', ['method' => 'GET', 'session' => $U['technician'], 'get' => ['customer' => $cB]])['status'] === 404, "a technician cannot open another customer's report");

// 3.101.2: the Security Center overview summarises exposure instead of listing it as planned.
$scSrc = (string)file_get_contents(TEST_ROOT . '/security_center.php');
T::ok(str_contains($scSrc, 'exposure_fleet()') && !str_contains($scSrc, 'Planned (exposure'), 'the Security Center overview summarises the latest exposure assessments');

// 3.101.4: a certificate reported as not in use ("no") is not a finding.
$fwC = ex_fw($cA, $home, []);
db()->prepare("INSERT INTO firewall_certificates (firewall_id, refid, name, in_use, not_after, days_remaining) VALUES (?, 'oldgui', 'Old GUI cert', 'no', DATE_SUB(NOW(), INTERVAL 30 DAY), -30)")->execute([$fwC]);
$ac = exposure_assess($fwC);
T::ok(!isset($keys($ac)['cert_expiring']), 'an expired certificate that is not in use is not counted');
db()->prepare("INSERT INTO firewall_certificates (firewall_id, refid, name, in_use, not_after, days_remaining) VALUES (?, 'livecert', 'Live cert', 'yes', DATE_ADD(NOW(), INTERVAL 3 DAY), 3)")->execute([$fwC]);
T::ok(isset($keys(exposure_assess($fwC))['cert_expiring']), 'a certificate in use that expires soon is');
db()->prepare('DELETE FROM firewall_certificates WHERE firewall_id = ?')->execute([$fwC]);

T::group('Published services inventory (3.113.0)');
$homeX = file_get_contents(TEST_ROOT . '/tests/fixtures/configs/opnsense-26.7-home-sanitized.xml');
$svc = fn(string $xml) => array_values(array_filter(exposure_config_checks($xml)['services'] ?? [], fn($sv) => $sv['port'] === '32400'))[0] ?? null;
$open = $svc($homeX);
T::ok($open !== null && $open['target'] === '10.0.0.3' && $open['restriction'] === null, 'the forwarded service is listed, open to the internet');
// An OPNManager restriction as the renderer writes it (MVC rule with the [opnmgr:] marker).
$withRule = function (string $src, string $descr) use ($homeX): string {
    $rule = '<rule uuid="00000000-0000-4000-8000-000000000001"><enabled>1</enabled><action>block</action><interface>wan</interface><direction>in</direction>'
          . '<ipprotocol>inet46</ipprotocol><protocol>tcp</protocol><source_net>' . $src . '</source_net><destination_net>10.0.0.3</destination_net>'
          . '<destination_port>32400</destination_port><description>' . $descr . '</description></rule>';
    $d = new DOMDocument();
    $d->loadXML($homeX);
    $rules = (new DOMXPath($d))->query('/*/OPNsense/Firewall/Filter/rules')->item(0);
    if (!$rules) { throw new RuntimeException('fixture has no MVC filter rules element'); }
    $frag = $d->createDocumentFragment();
    $frag->appendXML($rule);
    $rules->appendChild($frag);
    return $d->saveXML();
};
T::eq('country', $svc($withRule('OPNMGR_GEO_SVC32400', 'Security Center GeoIP: Plex: block sources outside the allowed countries [opnmgr:tpl=7:obj=geo_svc32400__rule]'))['restriction'] ?? null,
      'a country restriction for that service is recognised');
T::eq('vpn_only', $svc($withRule('any', 'Security Center GeoIP: Plex: reachable over VPN only [opnmgr:tpl=7:obj=geo_svc32400__rule]'))['restriction'] ?? null,
      'a VPN-only restriction is recognised');
$foreign = $svc($withRule('any', 'someone else\'s block rule'));
T::ok($foreign !== null && array_key_exists('restriction', $foreign) && $foreign['restriction'] === null, 'a block rule OPNManager did not write is not counted as a restriction');
$page = (string)file_get_contents(TEST_ROOT . '/security_exposure.php');
T::ok(str_contains($page, 'Published services') && str_contains($page, '/security_geo.php?') && str_contains($page, "can('template.manage')"),
      'the exposure page lists the services and offers prefilled country or VPN-only restrictions to those who may save them');

// ---------------------------------------------------------------------------------------------------------------------
T::group('Automatic assessment is off by default; Assess now always works (3.144.0)');
$autoWas = db()->query("SELECT value FROM settings WHERE name = 'exposure_auto_assess'")->fetchColumn();
db()->exec("DELETE FROM settings WHERE name = 'exposure_auto_assess'");
T::ok(!exposure_auto_enabled(), 'off unless an administrator turns it on');
$cron = fn() => (string)shell_exec('DB_NAME=' . escapeshellarg((string)getenv('DB_NAME')) . ' ' . escapeshellarg(PHP_BINARY) . ' ' . escapeshellarg(TEST_ROOT . '/cron/exposure_assess.php') . ' 2>&1');
$before = (int)db()->query('SELECT COUNT(*) FROM exposure_assessments')->fetchColumn();
$out = $cron();
T::ok(str_contains($out, 'skipped: automatic assessment is off') && (int)db()->query('SELECT COUNT(*) FROM exposure_assessments')->fetchColumn() === $before,
      'the scheduled job assesses nothing while it is off, and says so (' . trim($out) . ')');
$pg = call_endpoint('security_exposure.php', ['method' => 'GET', 'session' => $U['admin']]);
T::ok(str_contains($pg['body'], 'Automatic assessment:') && str_contains($pg['body'], '>Off<') && str_contains($pg['body'], 'Turn automatic on') && str_contains($pg['body'], 'Assess now'),
      'the page shows it is off, with Assess now and a switch');
call_endpoint('security_exposure.php', ['method' => 'POST', 'session' => $U['technician'], 'post' => ['csrf' => str_repeat('x', 64), 'action' => 'auto', 'on' => '1']]);
T::ok(!exposure_auto_enabled(), 'only administrators (security.manage) turn it on');
$pgOn = call_endpoint('security_exposure.php', ['method' => 'POST', 'session' => $U['admin'], 'post' => ['csrf' => str_repeat('x', 64), 'action' => 'auto', 'on' => '1']]);
T::ok(exposure_auto_enabled() && str_contains($pgOn['body'], 'every 6 hours'), 'an administrator turns it on');
$out = $cron();
T::ok(str_contains($out, 'assessed ') && (int)db()->query('SELECT COUNT(*) FROM exposure_assessments')->fetchColumn() > $before, 'when on, the scheduled job assesses (' . trim($out) . ')');
exposure_set_auto(false);
T::ok(!exposure_auto_enabled(), 'and off again');
if ($autoWas !== false) { db()->prepare("UPDATE settings SET value = ? WHERE name = 'exposure_auto_assess'")->execute([$autoWas]); } else { db()->exec("DELETE FROM settings WHERE name = 'exposure_auto_assess'"); }

exit(T::summary());
