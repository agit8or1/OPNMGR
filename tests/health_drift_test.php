<?php
/**
 * OPNMGR configuration drift and firewall health tests.
 *
 * Run with: php tests/health_drift_test.php
 * Creates and removes its own fixtures.
 */

require_once __DIR__ . '/bootstrap.php';
require_once TEST_ROOT . '/inc/bootstrap_agent.php';
require_once TEST_ROOT . '/inc/config_drift.php';
require_once TEST_ROOT . '/inc/firewall_health.php';
require_once TEST_ROOT . '/inc/security_posture.php';

$fwId = 0;
register_shutdown_function(function () use (&$fwId) {
    if (!$fwId) return;
    foreach (['firewall_gateways','firewall_gateway_events','firewall_vpn_tunnels','firewall_vpn_events',
              'firewall_carp','firewall_services','firewall_certificates','config_baselines',
              'config_drift','backups','audit_log'] as $t) {
        try { db()->prepare("DELETE FROM {$t} WHERE firewall_id = ?")->execute([$fwId]); } catch (Throwable $e) {}
    }
    db()->prepare('DELETE FROM firewalls WHERE id = ?')->execute([$fwId]);
});

db()->prepare('INSERT INTO firewalls (hostname, ip_address, hardware_id, status) VALUES (?,?,?,"online")')
    ->execute(['__test_fw_health__', '198.51.100.11', hash('md5', 'hd' . random_bytes(6))]);
$fwId = (int)db()->lastInsertId();

/** Minimal but realistic OPNsense config. */
function cfg(string $hostname = 'fw', string $extraRule = '', string $revTime = '1700000000'): string {
    return <<<XML
<?xml version="1.0"?>
<opnsense>
  <revision><username>root@1.2.3.4</username><time>{$revTime}</time><description>/ui/edit</description></revision>
  <system><hostname>{$hostname}</hostname><domain>example.net</domain></system>
  <interfaces><wan><if>igc0</if><enable>1</enable></wan><lan><if>igc1</if><enable>1</enable></lan></interfaces>
  <filter>
    <rule><type>pass</type><interface>wan</interface><descr>Allow HTTPS</descr><protocol>tcp</protocol><created><time>111</time></created></rule>
    {$extraRule}
  </filter>
</opnsense>
XML;
}

// ===========================================================================
T::group('Config drift: canonicalisation');

$base = cfg();

T::ok(drift_fingerprint($base)['ok'], 'a well-formed config fingerprints');
T::ok(!drift_fingerprint('<opnsense><broken>')['ok'], 'malformed XML is rejected');

$identical = drift_compare($base, $base);
T::ok(!$identical['changed'], 'a config does not drift from itself');

// Whitespace and self-closing style must not register as drift: two backups of
// an untouched firewall routinely differ this way.
$reformatted = str_replace(
    ['<enable>1</enable>', "\n  "],
    ['<enable>1</enable>' . "\n\n\t", "\n    "],
    $base
);
T::ok(!drift_compare($base, $reformatted)['changed'], 'whitespace differences are not drift');

$selfClosed = str_replace('<domain>example.net</domain>', '<domain>example.net</domain><spare/>', $base);
T::ok(drift_compare($base, $selfClosed)['changed'], 'an added element IS drift');

// The <revision> block is stamped on every save.
$revised = cfg('fw', '', '1799999999');
T::ok(!drift_compare($base, $revised)['changed'], 'the revision block is ignored');

// Rule created/updated timestamps are volatile.
$retimed = str_replace('<time>111</time>', '<time>999</time>', $base);
T::ok(!drift_compare($base, $retimed)['changed'], 'rule created/updated timestamps are ignored');

// Real changes are caught.
$renamed = cfg('fw-renamed');
$cmp = drift_compare($base, $renamed);
T::ok($cmp['changed'], 'a hostname change is drift');
T::eq(['system'], $cmp['modified'], 'and is attributed to the system section');

$extraRule = '<rule><type>block</type><interface>wan</interface><descr>Block SMB</descr><protocol>tcp</protocol></rule>';
$withRule = cfg('fw', $extraRule);
$cmp = drift_compare($base, $withRule);
T::ok($cmp['changed'], 'an added firewall rule is drift');
T::eq(['filter'], $cmp['modified'], 'and is attributed to the filter section');

// Element order within a parent should not matter.
$reordered = str_replace(
    '<hostname>fw</hostname><domain>example.net</domain>',
    '<domain>example.net</domain><hostname>fw</hostname>',
    $base
);
T::ok(!drift_compare($base, $reordered)['changed'], 'element ordering is not drift');

T::group('Config drift: readable differences');

$diff = drift_section_diff($base, $withRule, 'filter', 20);
T::eq(1, count($diff), 'an added rule produces exactly one difference, not one per field');
T::eq('added', $diff[0]['change'] ?? '', 'it is reported as an addition');
T::ok(str_contains((string)($diff[0]['to'] ?? ''), 'Block SMB'),
      'the rule is described by its description, not an opaque index');

// ===========================================================================
T::group('Health ingestion');

$now = time();
health_ingest($fwId, [
    'gateways' => [
        ['name' => 'WAN_GW', 'interface' => 'igc0', 'status' => 'none',
         'delay' => '12.4 ms', 'loss' => '0.0 %', 'is_default' => true],
        ['name' => 'WAN2_GW', 'status' => 'down', 'loss' => '100.0 %'],
    ],
    'vpn' => [
        ['type' => 'wireguard', 'name' => 'wg0', 'status' => 'up',
         'latest_handshake' => $now, 'rx_bytes' => 100, 'tx_bytes' => 200],
        ['type' => 'bogusvpn', 'name' => 'nope', 'status' => 'up'],
    ],
    'services' => [
        ['name' => 'unbound', 'running' => true],
        ['name' => 'openvpn', 'running' => false],
    ],
    'certificates' => [
        // Offset by half a day so floor() lands solidly on 5. Sitting exactly
        // on the boundary made this flaky: any elapsed time between capturing
        // $now and the ingest computing time() dropped the result to 4.
        ['refid' => 'c1', 'name' => 'webgui', 'not_after' => $now + 86400 * 5 + 43200],
        ['refid' => 'c2', 'name' => 'old',    'not_after' => $now - 86400 * 3],
    ],
    'carp' => ['peer_host' => 'peer.example', 'vhids' => [
        ['vhid' => '1', 'state' => 'MASTER', 'interface' => 'igc0'],
    ]],
]);

$gw = db()->prepare('SELECT * FROM firewall_gateways WHERE firewall_id = ? ORDER BY name');
$gw->execute([$fwId]);
$gws = $gw->fetchAll(PDO::FETCH_ASSOC);
T::eq(2, count($gws), 'both gateways stored');
$byName = array_column($gws, null, 'name');
T::eq('12.40', (string)$byName['WAN_GW']['latency_ms'], 'a unit-suffixed latency is parsed');
T::eq('100.00', (string)$byName['WAN2_GW']['loss_percent'], 'a unit-suffixed loss percentage is parsed');
T::eq(1, (int)$byName['WAN_GW']['is_default'], 'the default gateway flag is stored');

$vpn = db()->prepare('SELECT * FROM firewall_vpn_tunnels WHERE firewall_id = ?');
$vpn->execute([$fwId]);
$tunnels = $vpn->fetchAll(PDO::FETCH_ASSOC);
T::eq(1, count($tunnels), 'an unknown VPN type is rejected rather than stored');
T::eq('wireguard', $tunnels[0]['vpn_type'], 'the valid tunnel is kept');

$certs = db()->prepare('SELECT refid, days_remaining FROM firewall_certificates WHERE firewall_id = ? ORDER BY refid');
$certs->execute([$fwId]);
$cs = array_column($certs->fetchAll(PDO::FETCH_ASSOC), 'days_remaining', 'refid');
T::eq(5, (int)$cs['c1'], 'days remaining is computed server-side, not trusted from the agent');
T::ok((int)$cs['c2'] < 0, 'an expired certificate has negative days remaining');

// 3.102.1: only certificates in use count. "no" is skipped; NULL (an old agent) still counts.
health_ingest_certificates($fwId, [
    ['refid' => 'c1', 'name' => 'webgui',   'not_after' => $now + 86400 * 5 + 43200, 'in_use' => 'yes'],
    ['refid' => 'c2', 'name' => 'old',      'not_after' => $now - 86400 * 3,         'in_use' => 'no'],
    ['refid' => 'c3', 'name' => 'leftover', 'not_after' => $now + 86400 * 2,         'in_use' => 'no'],
    ['refid' => 'c4', 'name' => 'legacy',   'not_after' => $now - 86400 * 1],
]);
T::ok(health_cert_in_use(['in_use' => 'yes']) && health_cert_in_use(['in_use' => null]) && health_cert_in_use(['in_use' => 'webgui'])
      && !health_cert_in_use(['in_use' => 'no']) && !health_cert_in_use(['in_use' => ' No ']), 'in use unless the agent says it is not');
$exp = array_column(array_filter(health_expiring_certificates(), fn($c) => (int)$c['firewall_id'] === $fwId), 'refid');
sort($exp);
T::eq(['c1', 'c4'], $exp, 'expiring certificates list only those in use (and those an old agent cannot classify)');
$sumQ = db()->prepare('SELECT COUNT(*) FROM firewall_certificates WHERE firewall_id = ? AND days_remaining < 0 AND ' . health_cert_in_use_sql());
$sumQ->execute([$fwId]);
T::eq(1, (int)$sumQ->fetchColumn(), 'the SQL rule agrees: the expired unused certificate is not counted, the unknown one is');
$h = health_for_firewall($fwId);
$tail = array_column(array_slice($h['certificates'], -2), 'refid');
sort($tail);
T::eq(['c2', 'c3'], $tail, 'the firewall page lists unused certificates after those in use');
foreach (['inc/dashboard/data.php' => 'the dashboard (summary card, attention, security)', 'firewall_health.php' => 'the fleet health table', 'inc/connect/sync.php' => 'Connect sync'] as $f => $what) {
    T::ok(str_contains(file_get_contents(TEST_ROOT . '/' . $f), 'health_cert_in_use_sql('), "{$what} applies the rule");
}
T::ok(str_contains(file_get_contents(TEST_ROOT . '/cron/evaluate_alerts.php'), '!health_cert_in_use($cert)'), 'alerts use the same rule');

$carp = db()->prepare('SELECT carp_enabled, carp_state FROM firewalls WHERE id = ?');
$carp->execute([$fwId]);
$c = $carp->fetch(PDO::FETCH_ASSOC);
T::eq(1, (int)$c['carp_enabled'], 'CARP is flagged enabled');
T::eq('MASTER', $c['carp_state'], 'the node rolls up to MASTER');

T::group('Health: transitions and pruning');

health_ingest($fwId, ['gateways' => [
    ['name' => 'WAN_GW', 'status' => 'down', 'loss' => '100.0 %'],
    ['name' => 'WAN2_GW', 'status' => 'down'],
]]);

$ev = db()->prepare('SELECT * FROM firewall_gateway_events WHERE firewall_id = ? ORDER BY id DESC');
$ev->execute([$fwId]);
$events = $ev->fetchAll(PDO::FETCH_ASSOC);
T::eq(1, count($events), 'exactly one transition is recorded');
T::eq('none', $events[0]['from_status'], 'the previous status is captured');
T::eq('down', $events[0]['to_status'], 'the new status is captured');

health_ingest($fwId, ['services' => [['name' => 'unbound', 'running' => true]]]);
$svc = db()->prepare('SELECT name FROM firewall_services WHERE firewall_id = ?');
$svc->execute([$fwId]);
T::eq(['unbound'], $svc->fetchAll(PDO::FETCH_COLUMN), 'services no longer reported are pruned');

// An absent section must leave existing state alone.
health_ingest($fwId, ['gateways' => [['name' => 'WAN_GW', 'status' => 'down']]]);
$svc->execute([$fwId]);
T::eq(1, count($svc->fetchAll(PDO::FETCH_COLUMN)), 'an omitted section does not wipe stored state');

// An empty section means "none here" and does clear.
health_ingest($fwId, ['services' => []]);
$svc->execute([$fwId]);
T::eq(0, count($svc->fetchAll(PDO::FETCH_COLUMN)), 'an explicitly empty section clears state');

T::group('Health: input validation');

T::eq(12.4, health_clamp_float('12.4 ms', 0, 1000), 'unit suffixes are stripped');
T::eq(null, health_clamp_float('n/a', 0, 1000),      'non-numeric text yields null');
T::eq(100.0, health_clamp_float('9999', 0, 100),     'values are clamped to range');
T::eq(null, health_clamp_float(null, 0, 100),        'null stays null');
T::eq(null, health_parse_timestamp(0),               'a zero timestamp is null');
T::eq(null, health_parse_timestamp(99999999999),     'an absurd future timestamp is rejected');
T::ok(health_parse_timestamp(time()) !== null,       'a plausible timestamp is accepted');
T::eq(null, health_clean_string(''),                 'an empty string is null');
T::eq('ab', health_clean_string("a\x00b"),           'control characters are stripped');

T::eq('critical', health_gateway_severity(['status' => 'down', 'loss_percent' => null, 'latency_ms' => null]),
      'a down gateway is critical');
T::eq('ok', health_gateway_severity(['status' => 'none', 'loss_percent' => 0, 'latency_ms' => 5]),
      'a healthy gateway is ok');
T::eq('warning', health_gateway_severity(['status' => 'none', 'loss_percent' => 50, 'latency_ms' => 5]),
      'high packet loss is a warning even when the status reads healthy');

T::eq('expired', health_cert_severity(-1), 'a past expiry is expired');
T::eq('critical', health_cert_severity(3), 'three days out is critical');
T::eq('ok', health_cert_severity(365),     'a year out is fine');
T::eq('unknown', health_cert_severity(null), 'an unknown expiry is unknown');

T::eq('online', health_gateway_label('none'), 'OPNsense "none" is presented as online');


// ===========================================================================
T::group('Backup readability: no silent staleness');

// A row whose file simply does not exist is "missing" - the expected result of
// an upload that never arrived, and callers should move on.
$missing = resolve_backup_path_status(['storage_path' => '/nonexistent/dir/nope.xml', 'backup_file' => '']);
T::eq('missing', $missing['status'], 'a backup with no file anywhere reports missing');
T::eq(null, $missing['path'], 'and yields no path');

// A file that exists but cannot be read is a permissions problem, NOT a missing
// backup. Conflating the two is what let a six-month-old config answer a
// security question without anyone noticing.
$tmp = sys_get_temp_dir() . '/opnmgr_unreadable_' . getmypid() . '.xml';
file_put_contents($tmp, '<opnsense/>');
$readable = resolve_backup_path_status(['storage_path' => $tmp, 'backup_file' => '']);
T::eq('ok', $readable['status'], 'a readable file reports ok');

if (function_exists('posix_geteuid') && posix_geteuid() !== 0) {
    chmod($tmp, 0000);
    clearstatcache(true, $tmp);
    $unreadable = resolve_backup_path_status(['storage_path' => $tmp, 'backup_file' => '']);
    T::eq('unreadable', $unreadable['status'], 'a present but unreadable file reports unreadable, not missing');
    T::eq(null, $unreadable['path'], 'and still yields no path');
    chmod($tmp, 0644);
} else {
    T::ok(true, 'unreadable-file check skipped (running as root, which can read anything)');
    T::ok(true, 'unreadable-file path check skipped');
}
@unlink($tmp);

$fresh = drift_config_freshness($fwId);
T::ok(array_key_exists('stale', $fresh),   'freshness reports whether the config is stale');
T::ok(array_key_exists('used_at', $fresh), 'and which configuration it used');
T::ok($fresh['message'] !== '',            'and says so in words a person can act on');

// ===========================================================================
T::group('Security posture is computed, not asserted');

// SSH wide open must be reported as critical.
$openCfg = ['system' => ['ssh' => ['enabled' => 'enabled', 'port' => '22']],
            'filter' => ['rule' => [
                ['type' => 'pass', 'interface' => 'wan', 'descr' => 'SSH any',
                 'destination' => ['port' => '22'], 'source' => ['any' => '']],
            ]]];
$p = ssh_posture($openCfg);
T::eq('wan_open', $p['exposure'], 'a WAN pass rule from any source is exposure wan_open');
T::eq('critical', $p['severity'], 'and is critical');

// Source-restricted is a different, lesser finding.
$restrictedCfg = ['system' => ['ssh' => ['enabled' => 'enabled', 'port' => '22']],
                  'filter' => ['rule' => [
                      ['type' => 'pass', 'interface' => 'wan', 'descr' => 'mgmt',
                       'destination' => ['port' => '22'], 'source' => ['address' => '203.0.113.9']],
                  ]]];
$p = ssh_posture($restrictedCfg);
T::eq('wan_restricted', $p['exposure'], 'a source-restricted WAN rule is wan_restricted, not open');
T::eq('warning', $p['severity'], 'and is a warning rather than critical');
T::eq(['203.0.113.9'], $p['sources'], 'and the permitted source is reported');

// sshd on with no WAN rule is not reachable from the internet.
$lanCfg = ['system' => ['ssh' => ['enabled' => 'enabled', 'port' => '22']], 'filter' => []];
$p = ssh_posture($lanCfg);
T::eq('lan_only', $p['exposure'], 'sshd enabled with no WAN rule is lan_only');
T::eq('ok', $p['severity'], 'and is not a finding');

// A disabled rule permits nothing.
$disabledCfg = ['system' => ['ssh' => ['enabled' => 'enabled', 'port' => '22']],
                'filter' => ['rule' => [
                    ['type' => 'pass', 'interface' => 'wan', 'disabled' => '1',
                     'destination' => ['port' => '22'], 'source' => ['any' => '']],
                ]]];
T::eq('lan_only', ssh_posture($disabledCfg)['exposure'], 'a disabled rule does not count as exposure');

// A block rule is not exposure either.
$blockCfg = ['system' => ['ssh' => ['enabled' => 'enabled', 'port' => '22']],
             'filter' => ['rule' => [
                 ['type' => 'block', 'interface' => 'wan',
                  'destination' => ['port' => '22'], 'source' => ['any' => '']],
             ]]];
T::eq('lan_only', ssh_posture($blockCfg)['exposure'], 'a block rule is not exposure');

// sshd off outranks everything.
$offCfg = ['system' => ['ssh' => []], 'filter' => ['rule' => [
    ['type' => 'pass', 'interface' => 'wan', 'destination' => ['port' => '22'], 'source' => ['any' => '']],
]]];
$p = ssh_posture($offCfg);
T::eq('none', $p['exposure'], 'a disabled SSH service reports exposure none');
T::eq('ok', $p['severity'], 'and is not a finding regardless of rules');

// An unrecognised source must fail towards "open", never towards "safe".
$weirdCfg = ['system' => ['ssh' => ['enabled' => 'enabled', 'port' => '22']],
             'filter' => ['rule' => [
                 ['type' => 'pass', 'interface' => 'wan',
                  'destination' => ['port' => '22'], 'source' => ['something_odd' => 'x']],
             ]]];
T::eq('wan_open', ssh_posture($weirdCfg)['exposure'],
      'an unrecognised source is treated as open, not assumed safe');

// A non-default SSH port is honoured.
$altPort = ['system' => ['ssh' => ['enabled' => 'enabled', 'port' => '2222']],
            'filter' => ['rule' => [
                ['type' => 'pass', 'interface' => 'wan',
                 'destination' => ['port' => '2222'], 'source' => ['any' => '']],
            ]]];
$p = ssh_posture($altPort);
T::eq('2222', $p['port'], 'a non-default SSH port is read from the config');
T::eq('wan_open', $p['exposure'], 'and exposure is evaluated against that port');


exit(T::summary());
