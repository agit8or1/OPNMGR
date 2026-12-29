<?php
/**
 * Normalised configuration snapshot, schema opnmgr-snapshot/1 (inc/providers/snapshot.php).
 *
 * Built from the existing fixtures only (synthetic pfSense CE/Plus, synthetic OPNsense rule fixtures, sanitised
 * OPNsense exports). Pins: schema and parser version, native ids, rule order and section/scope/direction/quick/action/
 * logging as the config model gives them, NAT mode, HA, VLANs and DHCP where present, provenance (backup time, never
 * live; vendor_config_export; never verified_restorable_backup), opaque sections listed, no secrets, no raw copy.
 *
 *   tests/lib/make_test_db.sh && DB_NAME=opnsense_fw_test php tests/provider_snapshot_test.php
 */

require_once __DIR__ . '/bootstrap.php';
require_once TEST_ROOT . '/inc/providers/snapshot.php';

$fx = fn(string $p) => (string)file_get_contents(TEST_ROOT . '/tests/fixtures/' . $p);
$ctx = ['firewall_id' => 41, 'hostname' => 'fw-a', 'customer_id' => 7, 'site_id' => 3, 'backup_id' => 900,
        'backup_at' => '2026-12-01 10:00:00', 'platform_family' => 'pfsense', 'platform_edition' => 'community',
        'platform_os_version' => '2.7.2-RELEASE'];

// ===========================================================================
T::group('pfSense CE (synthetic fixture)');
$s = provider_snapshot_build($fx('configs/pfsense-ce-2.7.2-synthetic.xml'), $ctx);
T::ok($s['ok'] && $s['schema'] === 'opnmgr-snapshot/1', 'built with schema opnmgr-snapshot/1');
T::eq(['firewall_id' => 41, 'hostname' => 'fw-a', 'config_hostname' => 'branch-ce', 'family' => 'pfsense', 'recorded_family' => 'pfsense',
       'edition' => 'community', 'os_version' => '2.7.2-RELEASE', 'config_version' => '23.3'], $s['device'], 'device identity from the row and the file');
T::ok($s['tenant'] === ['customer_id' => 7] && $s['site'] === ['site_id' => 3] && $s['controller'] === null, 'tenant, site, and no controller');
T::eq('single_routing_table', $s['routing_context']['kind'], 'one routing context');
$rules = $s['rules']['items'];
T::eq(['1700000001', '1700000002', '1700000003', '1700000004'], array_column($rules, 'native_id'), 'rules keep pfSense trackers as native ids, in document order');
T::eq([1, 2, 3, 4], array_column($rules, 'position'), 'positions are the native evaluation order');
T::ok($rules[0]['scope'] === 'floating' && $rules[0]['quick'] && $rules[0]['direction'] === 'in' && $rules[0]['action'] === 'block'
      && $rules[0]['interfaces'] === ['wan', 'opt1'], 'the floating rule keeps quick, direction, action and both interfaces');
T::ok($rules[1]['scope'] === 'interface' && $rules[1]['quick'] && $rules[1]['section'] === 'legacy', 'interface rules are implicitly quick, legacy section');
T::ok($rules[2]['log'] && !$rules[3]['enabled'], 'logging and disabled state kept');
T::ok(str_contains($s['rules']['ordering'], 'floating rules are evaluated before interface rules'), 'the ordering rule is stated');
T::eq('hybrid', $s['nat']['outbound_mode'], 'outbound NAT mode');
T::eq(1, count($s['nat']['port_forwards']), 'port forwards kept apart from filter rules');
T::ok($s['ha']['configured'] && count($s['ha']['carp_vips']) >= 1 && $s['ha']['sync_items'] === ['rules', 'aliases', 'nat', 'dns'], 'HA: CARP VIPs and sync items');
T::eq(['MGMT_HOSTS', 'WEB_PORTS'], array_column($s['addresses'], 'native_id'), 'legacy aliases use their names as native ids');
T::ok(in_array('lan', array_column($s['zones'], 'native_id'), true) && $s['zones'][0]['kind'] === 'floating', 'zones: floating, self, interfaces');
T::ok(count($s['routes']) === 1 && $s['vpns']['wireguard']['peer_count'] >= 1, 'routes and a VPN summary');
$p = $s['provenance'];
T::ok($p['source_kind'] === 'vendor_config_export' && $p['backup_id'] === 900 && $p['source_timestamp'] === '2026-12-01 10:00:00'
      && str_contains($p['source_timestamp_meaning'], 'not the live state'), 'provenance: a vendor config export at backup time, labelled not live');
T::ok($p['restore_verified'] === false && $p['regenerable'] === false && $p['parser_version'] === PROVIDER_SNAPSHOT_PARSER_VERSION,
      'never claims a verified restorable backup and is never regenerated into a config');
T::eq(hash('sha256', $fx('configs/pfsense-ce-2.7.2-synthetic.xml')), $p['raw_sha256'], 'the raw file is referenced by checksum');
T::ok(in_array('cert', $s['unsupported'], true) && in_array('installedpackages', $s['unsupported'], true), 'unmodelled sections are listed: ' . implode(', ', $s['unsupported']));

// ===========================================================================
T::group('OPNsense (MVC rules, synthetic) and a sanitised real export');
$o = provider_snapshot_build($fx('rules/opnsense-mvc.xml'), ['firewall_id' => 42, 'backup_id' => 901, 'backup_at' => '2026-12-02 11:00:00']);
$mvc = array_values(array_filter($o['rules']['items'], fn($r) => $r['section'] === 'mvc'));
T::eq(6, count($mvc), 'all six MVC rules');
$seq = array_column($mvc, 'sequence');
$sorted = $seq; sort($sorted);
T::ok($seq === $sorted && array_column($mvc, 'position') === range(1, 6), 'MVC rules in sequence order with positions 1..6');
T::ok($mvc[0]['native_id'] !== '' && str_contains($fx('rules/opnsense-mvc.xml'), 'uuid="' . $mvc[0]['native_id'] . '"'), 'MVC rules keep their uuid attribute as native id');
T::ok(in_array('OPNsense/Firewall/Filter/npt', $o['unsupported'], true), 'an unread MVC Filter section (NPTv6) is listed as unsupported');
T::ok(str_contains($o['rules']['ordering'], 'not restated'), 'no order between the MVC and legacy sections is invented');
$e = provider_snapshot_build($fx('configs/opnsense-26.7-edge-sanitized.xml'), ['firewall_id' => 43]);
T::eq(67, count($e['rules']['items']), 'the sanitised OPNsense export: 67 rules');
T::ok($e['dhcp'] && $e['dhcp'][0]['range_from'] === '192.168.22.10' && is_int($e['dhcp'][0]['static_mappings']), 'DHCP range, static mappings counted not copied');
T::ok(in_array('OPNsense/Kea', $e['unsupported'], true) && in_array('OPNsense/HAProxy', $e['unsupported'], true), 'Kea and HAProxy listed as not modelled');
T::eq([], $e['vlans'], 'an empty <vlan/> placeholder is not a VLAN');
$names = array_column($e['services'], 'name');
T::ok(in_array('dns_resolver', $names, true) && in_array('webgui', $names, true), 'service switches read from the configuration');
$x = provider_snapshot_build('<?xml version="1.0"?><pfsense><version>23.3</version><vlans><vlan><if>igb1</if><tag>30</tag><vlanif>igb1.30</vlanif><descr>Guest</descr></vlan></vlans>'
    . '<ifgroups><ifgroupentry><ifname>INSIDE</ifname><members>lan opt1</members></ifgroupentry></ifgroups>'
    . '<schedules><schedule><name>Work</name><timerange/><timerange/></schedule></schedules></pfsense>');
T::ok($x['vlans'] === [['native_id' => 'igb1.30', 'parent' => 'igb1', 'tag' => '30', 'description' => 'Guest']], 'VLANs with parent and tag');
T::ok($x['groups'][0]['members'] === ['lan', 'opt1'] && $x['schedules'][0]['time_ranges'] === 2, 'interface groups and schedules');
T::ok(in_array('INSIDE', array_column($x['zones'], 'native_id'), true), 'an interface group is a zone');
T::eq('vendor_config_export', $x['provenance']['source_kind'], 'default source kind');
T::eq('partial_api_snapshot', provider_snapshot_build('<pfsense/>', ['source_kind' => 'partial_api_snapshot'])['provenance']['source_kind'], 'partial_api_snapshot is a recognised kind');
T::eq('vendor_config_export', provider_snapshot_build('<pfsense/>', ['source_kind' => 'verified_restorable_backup'])['provenance']['source_kind'],
      'verified_restorable_backup cannot be asserted by a caller');

// ===========================================================================
T::group('Safety');
foreach (glob(TEST_ROOT . '/tests/fixtures/{configs,rules}/*.xml', GLOB_BRACE) as $f) {
    $j = json_encode(provider_snapshot_build((string)file_get_contents($f)));
    T::ok(!preg_match('/MUST-NEVER|FIXTURE-HASYNC|FIXTURE-CARP|BEGIN .*PRIVATE|\$2y\$|<\?xml/', $j), 'no secret and no raw XML in the snapshot: ' . basename($f));
}
T::ok(!provider_snapshot_build('<?xml version="1.0"?><!DOCTYPE x [<!ENTITY e SYSTEM "file:///etc/passwd">]><opnsense/>')['ok'], 'a DTD/entity configuration is refused');
T::ok(!provider_snapshot_build('<router/>')['ok'], 'an unknown root is refused');
$src = (string)file_get_contents(TEST_ROOT . '/inc/providers/snapshot.php');
T::ok(!preg_match('/asXML|saveXML|DOMDocument|file_put_contents|INSERT\s+INTO/i', $src), 'the snapshot module never writes XML, files or rows');

exit(T::summary());
