<?php
/**
 * VPN designer (3.100.0), against the disposable database and the sanitized OPNsense 26.7 fixtures.
 *
 * Proves: each design produces the right pairs (and refuses incomplete input, duplicates and oversized designs);
 * transfer networks and per-firewall ports are allocated without clashes across the design; conflicts the single
 * wizard cannot see are found (two remote sites with overlapping networks behind one firewall, routes an existing
 * peer already carries, offline sites as warnings, WireGuard never configured, existing links); creating a design
 * makes one all-or-nothing site-to-site deployment per link and skips conflicting ones; permissions; page.
 *
 *   DB_NAME=opnsense_fw_test php tests/vpn_designer_test.php
 */

require_once __DIR__ . '/bootstrap.php';
require_once TEST_ROOT . '/inc/bootstrap_agent.php';
require_once TEST_ROOT . '/inc/auth.php';
require_once TEST_ROOT . '/inc/permissions.php';
require_once TEST_ROOT . '/inc/vpn/designer.php';

if (strpos((string)db()->query('SELECT DATABASE()')->fetchColumn(), 'opnsense_fw_test') !== 0) {
    fwrite(STDERR, "Refusing: not connected to a test database\n");
    exit(2);
}
$FIX = TEST_ROOT . '/tests/fixtures/configs';
$TMP = sys_get_temp_dir() . '/opnmgr-vd-' . getmypid();
@mkdir($TMP, 0700, true);
$FWS = [];
$U = [];
foreach (['admin', 'readonly'] as $role) {
    db()->prepare('INSERT INTO users (username, password, role, is_active, totp_secret) VALUES (?, "x", ?, 1, "JBSWY3DPEHPK3PXP")')->execute(['__vd_' . $role . bin2hex(random_bytes(3)), $role]);
    $uid = (int)db()->lastInsertId();
    $U[$role] = ['user_id' => $uid, 'username' => 'u' . $uid, 'role' => $role, 'session_version' => 0, 'twofa_verified' => true,
                 'login_time' => time(), 'last_activity' => time(), 'last_regenerated' => time(), 'csrf_token' => str_repeat('d', 64)];
}
register_shutdown_function(function () use (&$FWS, $TMP, $U) {
    if ($FWS) {
        $ids = implode(',', $FWS);
        foreach (db()->query("SELECT template_id FROM vpn_wg_links WHERE a_firewall_id IN ({$ids}) OR b_firewall_id IN ({$ids})")->fetchAll(PDO::FETCH_COLUMN) as $t) {
            foreach (['policy_deployments', 'policy_template_revisions'] as $tb) { db()->exec("DELETE FROM {$tb} WHERE template_id = " . (int)$t); }
            db()->exec('DELETE FROM policy_templates WHERE id = ' . (int)$t);
        }
        db()->exec("DELETE FROM vpn_wg_links WHERE a_firewall_id IN ({$ids}) OR b_firewall_id IN ({$ids})");
        db()->exec("DELETE FROM firewall_vpn_tunnels WHERE firewall_id IN ({$ids})");
        db()->exec("DELETE FROM vpn_designs WHERE name LIKE 'vd-test-%'");
        foreach (['backups', 'audit_log', 'policy_deployment_targets'] as $t) { db()->exec("DELETE FROM {$t} WHERE firewall_id IN ({$ids})"); }
        db()->exec("DELETE FROM firewalls WHERE id IN ({$ids})");
    }
    foreach ($U as $u) { db()->prepare('DELETE FROM users WHERE id = ?')->execute([$u['user_id']]); }
    exec('rm -rf ' . escapeshellarg($TMP));
});
/** A firewall from a fixture with its LAN moved to $lan (x.y.z.1/24), optionally offline. */
function vd_fw(string $xml, string $lanIp, bool $online = true): int {
    global $FWS, $TMP;
    $xml = preg_replace('#(<lan>.*?<ipaddr>)[^<]+(</ipaddr>)#s', '${1}' . $lanIp . '${2}', $xml, 1);
    $cols = ['hostname' => 'vd-' . bin2hex(random_bytes(3)) . '.example', 'ip_address' => '81.2.69.' . random_int(10, 250), 'wan_ip' => '81.2.69.' . random_int(10, 250),
             'hardware_id' => bin2hex(random_bytes(16)), 'status' => 'online', 'platform_family' => 'opnsense', 'platform_os_version' => '26.7.8',
             'platform_detection_confidence' => 'high', 'platform_verified_at' => date('Y-m-d H:i:s'), 'platform_probe' => json_encode(['opnsense_config_api' => true]),
             'last_checkin' => date('Y-m-d H:i:s', time() - ($online ? 60 : 7200))];
    db()->prepare('INSERT INTO firewalls (' . implode(',', array_keys($cols)) . ') VALUES (' . implode(',', array_fill(0, count($cols), '?')) . ')')->execute(array_values($cols));
    $id = $FWS[] = (int)db()->lastInsertId();
    $path = "{$TMP}/fw{$id}.xml";
    file_put_contents($path, $xml);
    db()->prepare('INSERT INTO backups (firewall_id, backup_file, description, backup_type, file_size, storage_path, checksum_sha256, validated, uploaded_at, created_at)
                   VALUES (?,?,?,"automated",?,?,?,1,NOW(),NOW())')->execute([$id, basename($path), 'test', strlen($xml), $path, hash('sha256', $xml)]);
    return $id;
}
$_SESSION = $U['admin'];
db()->prepare("INSERT INTO settings (name, value) VALUES ('policy_manager_source_ips', '10.50.0.5') ON DUPLICATE KEY UPDATE value = VALUES(value)")->execute();
db()->prepare("INSERT INTO settings (name, value) VALUES ('policy_max_backup_age_minutes', '60') ON DUPLICATE KEY UPDATE value = VALUES(value)")->execute();
$home = file_get_contents("{$FIX}/opnsense-26.7-home-sanitized.xml");
// The home fixture's own peer routes 192.168.22.0/24; sites below use other networks so only intended conflicts appear.

// ---------------------------------------------------------------------------------------------------------------------
T::group('Designs produce the right links');
$p = fn(array $in) => array_map(fn($x) => [$x[0], $x[1], $x['role']], vpn_design_pairs($in)['pairs']);
T::eq([[1, 2, 'link']], $p(['type' => 'point_to_point', 'nodes' => [1, 2]]), 'point to point: one link');
T::ok(!vpn_design_pairs(['type' => 'point_to_point', 'nodes' => [1, 2, 3]])['ok'], 'point to point needs exactly two');
T::eq([[9, 1, 'spoke'], [9, 2, 'spoke'], [9, 3, 'spoke']], $p(['type' => 'hub_spoke', 'hub' => 9, 'nodes' => [1, 2, 3, 9]]), 'hub and spoke: hub to each spoke');
T::eq(6, count($p(['type' => 'full_mesh', 'nodes' => [1, 2, 3, 4]])), 'full mesh of four: six links');
T::eq([[1, 3, 'mesh']], $p(['type' => 'partial_mesh', 'pairs' => ['1-3']]), 'partial mesh: the chosen pairs');
// 3.119.0: duplicate and self pairs are refused with a reason instead of being dropped silently.
T::ok(!vpn_design_pairs(['type' => 'partial_mesh', 'pairs' => ['1-3', '3-1']])['ok'] && !vpn_design_pairs(['type' => 'partial_mesh', 'pairs' => ['2-2']])['ok'],
    'partial mesh: duplicate and self pairs are refused');
T::eq([[8, 1, 'primary'], [9, 1, 'backup'], [8, 2, 'primary'], [9, 2, 'backup']], $p(['type' => 'primary_backup', 'hub' => 8, 'hub_backup' => 9, 'nodes' => [1, 2, 8, 9]]),
    'primary and backup: every site linked to both hubs');
T::ok(!vpn_design_pairs(['type' => 'full_mesh', 'nodes' => range(1, 8)])['ok'], 'a design is capped at ' . VPN_DESIGN_MAX_LINKS . ' links (8-site mesh is 28)');

// ---------------------------------------------------------------------------------------------------------------------
T::group('Allocation and conflicts across the design');
$hub = vd_fw($home, '10.20.0.1');
$s1 = vd_fw($home, '10.21.0.1');
$s2 = vd_fw($home, '10.22.0.1');
$s3 = vd_fw($home, '10.21.0.1');           // same network as s1
$off = vd_fw($home, '10.24.0.1', false);
$pv = vpn_design_preview(['type' => 'hub_spoke', 'hub' => $hub, 'nodes' => [$s1, $s2, $off]]);
$ready = array_values(array_filter($pv['links'], fn($l) => !$l['blockers']));
T::ok($pv['ok'] && count($ready) === 3, 'a clean hub and spoke is ready: ' . json_encode(array_column($pv['links'], 'blockers')));
$ports = array_map(fn($l) => $l['settings']['a_port'], $ready);
$nets = array_map(fn($l) => $l['settings']['tunnel_cidr'], $ready);
T::ok(count(array_unique($ports)) === 3 && count(array_unique($nets)) === 3, 'the hub gets a distinct port and every link a distinct transfer network');
T::ok($ready[0]['settings']['a_networks'] === '10.20.0.0/24' && $ready[0]['settings']['b_networks'] === '10.21.0.0/24', 'each side offers its own LAN');
$offLink = array_values(array_filter($pv['links'], fn($l) => $l['b'] === $off))[0];
T::ok(str_contains(implode(' ', $offLink['warnings']), 'offline') && !$offLink['blockers'], 'an offline site is a warning, not a blocker');
$pv2 = vpn_design_preview(['type' => 'hub_spoke', 'hub' => $hub, 'nodes' => [$s1, $s3]]);
T::ok(count(array_filter($pv2['links'], fn($l) => str_contains(implode(' ', $l['blockers']), 'networks overlap'))) === 2,
    'two spokes with the same network behind one hub are both blocked (the hub could not route both)');
$pv3 = vpn_design_preview(['type' => 'point_to_point', 'nodes' => [$hub, $s2]]);
T::ok(!$pv3['links'][0]['blockers'], 'a pair whose networks nothing else routes is ready');
$edgeLike = vd_fw($home, '192.168.22.1');   // the home fixture's existing peer already routes 192.168.22.0/24
$pv4 = vpn_design_preview(['type' => 'point_to_point', 'nodes' => [$s2, $edgeLike]]);
T::ok(str_contains(implode(' ', $pv4['links'][0]['blockers']), "already routes 192.168.22.0/24 to the WireGuard peer"), "a network an existing peer already routes is a conflict");
$noWg = preg_replace('#<wireguard>\s*<client version.*?</wireguard>#s', '', $home, 1);
$bare = vd_fw($noWg, '10.30.0.1');
T::ok(str_contains(implode(' ', vpn_design_preview(['type' => 'point_to_point', 'nodes' => [$hub, $bare]])['links'][0]['blockers']), 'never been configured'),
    'WireGuard never configured on a site is a blocker with what to do');

// ---------------------------------------------------------------------------------------------------------------------
T::group('Spoke-to-spoke through the hub (3.114.0)');
$plain = vpn_design_preview(['type' => 'hub_spoke', 'hub' => $hub, 'nodes' => [$s1, $s2]]);
T::eq('10.20.0.0/24', $plain['links'][0]['settings']['a_networks'], 'without the option a spoke reaches only the hub\'s network');
$via = vpn_design_preview(['type' => 'hub_spoke', 'hub' => $hub, 'nodes' => [$s1, $s2], 'spoke_to_spoke' => 1]);
$byB = array_column($via['links'], null, 'b');
T::eq('10.20.0.0/24, 10.22.0.0/24', $byB[$s1]['settings']['a_networks'] ?? null, 'spoke 1 routes spoke 2\'s network through the hub');
T::eq('10.20.0.0/24, 10.21.0.0/24', $byB[$s2]['settings']['a_networks'] ?? null, 'spoke 2 routes spoke 1\'s network through the hub');
T::ok(!$byB[$s1]['blockers'] && str_contains(implode(' ', $byB[$s1]['warnings']), 'through the hub'), 'the extra reach is shown as a note, not a conflict');
$v = vpn_s2s_validate($byB[$s1]['settings']);
T::ok($v['ok'], 'the widened link still passes the site-to-site validation: ' . implode('; ', $v['errors']));
$p2p = vpn_design_preview(['type' => 'point_to_point', 'nodes' => [$s1, $s2], 'spoke_to_spoke' => 1]);
T::eq('10.21.0.0/24', $p2p['links'][0]['settings']['a_networks'], 'the option only applies to hub designs');
$pb = vpn_design_preview(['type' => 'primary_backup', 'hub' => $hub, 'hub_backup' => $off, 'nodes' => [$s1, $s2], 'spoke_to_spoke' => 1]);
T::ok(count(array_filter($pb['links'], fn($l) => isset($l['settings']) && str_contains($l['settings']['a_networks'], ','))) === 4,
    'primary and backup: both hubs carry spoke-to-spoke routes');

// ---------------------------------------------------------------------------------------------------------------------
T::group('Creating a design');
$cr = vpn_design_create(['type' => 'hub_spoke', 'hub' => $hub, 'nodes' => [$s1, $s2, $s3]]);
$ok = array_filter($cr['results'], fn($r) => $r['ok']);
T::ok(count($cr['results']) === 3 && count($ok) === 1 && ($cr['results'][1]['ok'] ?? false), 'only the conflict-free link is created; the two overlapping spokes are skipped with the reason');
$created = array_values($ok)[0];
$dep = db()->query('SELECT coordination FROM policy_deployments WHERE id = ' . (int)$created['deployment_id'])->fetchColumn();
T::eq('all_or_nothing', $dep, 'the link is one all-or-nothing deployment for its two firewalls, like the wizard');
T::eq(1, (int)db()->query("SELECT COUNT(*) FROM vpn_wg_links WHERE status = 'active' AND ((a_firewall_id = {$hub} AND b_firewall_id = {$s2}) OR (a_firewall_id = {$s2} AND b_firewall_id = {$hub}))")->fetchColumn(),
    'the link exists between the hub and the spoke');
$again = vpn_design_preview(['type' => 'hub_spoke', 'hub' => $hub, 'nodes' => [$s2]]);
T::ok(str_contains(implode(' ', $again['links'][0]['blockers']), 'already linked'), 'an existing link is not planned twice');
$ex = $again['links'][0]['existing'] ?? null;
T::ok(is_array($ex) && $ex['link_id'] > 0 && array_key_exists($hub, $ex['sides']) && array_key_exists($s2, $ex['sides']),
    'an existing link carries its live state per side (3.114.0)');
T::ok($ex['sides'][$hub] === null, 'a side that has not reported the tunnel yet says so (null), not a made-up status');
$lk = db()->query('SELECT b_public_key FROM vpn_wg_links WHERE id = ' . (int)$ex['link_id'])->fetchColumn();
db()->prepare("INSERT INTO firewall_vpn_tunnels (firewall_id, vpn_type, name, peer, status, latest_handshake, rx_bytes, tx_bytes) VALUES (?, 'wireguard', 'x', ?, 'up', NOW(), 1048576, 2097152)")
    ->execute([$hub, $lk]);
$ex2 = vpn_design_preview(['type' => 'hub_spoke', 'hub' => $hub, 'nodes' => [$s2]])['links'][0]['existing'];
T::ok(($ex2['sides'][$hub]['status'] ?? '') === 'up' && (int)$ex2['sides'][$hub]['rx_bytes'] === 1048576, 'a reported side shows its status and traffic');
$r = call_endpoint('vpn_designer.php', ['method' => 'POST', 'session' => $U['readonly'], 'post' => ['csrf' => str_repeat('d', 64), 'action' => 'preview', 'type' => 'hub_spoke', 'hub' => $hub, 'nodes' => [$s2]]]);
T::ok(str_contains($r['body'], 'Existing link') && str_contains($r['body'], '/vpn_diagnostics.php?firewall=' . $hub), 'the page shows the existing link with health and a diagnostics link');
T::ok((bool)db()->query("SELECT COUNT(*) FROM audit_log WHERE action = 'vpn.designer.create'")->fetchColumn(), 'the design is audited');

// ---------------------------------------------------------------------------------------------------------------------
T::group('Page and permissions');
$r = call_endpoint('vpn_designer.php', ['method' => 'POST', 'session' => $U['readonly'], 'post' => ['csrf' => str_repeat('d', 64), 'action' => 'preview',
    'type' => 'point_to_point', 'nodes' => [$hub, $s1]]]);
T::ok($r['status'] === 200 && str_contains($r['body'], '<svg') && str_contains($r['body'], 'aria-label="Proposed links"') && !str_contains($r['body'], 'value="create"'),
    'read-only users can preview (diagram and table) but not create');
$n = (int)db()->query('SELECT COUNT(*) FROM vpn_wg_links')->fetchColumn();
call_endpoint('vpn_designer.php', ['method' => 'POST', 'session' => $U['readonly'], 'post' => ['csrf' => str_repeat('d', 64), 'action' => 'create', 'type' => 'point_to_point', 'nodes' => [$hub, $s1]]]);
T::eq($n, (int)db()->query('SELECT COUNT(*) FROM vpn_wg_links')->fetchColumn(), 'a read-only user cannot create links');
$r = call_endpoint('vpn_designer.php', ['method' => 'POST', 'session' => $U['admin'], 'post' => ['csrf' => str_repeat('d', 64), 'action' => 'create', 'type' => 'point_to_point', 'nodes' => [$hub, $s1]]]);
T::ok(str_contains($r['body'], 'Planned') && str_contains($r['body'], '/policy_deploy.php?id='), 'an administrator creates the design and gets the deployments');

// ---------------------------------------------------------------------------------------------------------------------
T::group('Saved designs and layout (3.114.0)');
$name = 'vd-test-' . bin2hex(random_bytes(3));
// 3.119.0: junk in the input or the layout is refused, not silently dropped.
T::ok(!vpn_design_save($name, ['type' => 'hub_spoke', 'hub' => $hub, 'nodes' => [$s1, $s2, 'x']], null, 'tester')['ok'], 'a malformed firewall id is refused');
T::ok(!vpn_design_save($name, ['type' => 'hub_spoke', 'hub' => $hub, 'nodes' => [$s1, $s2]], json_encode(['evil' => [1, 2]]), 'tester')['ok'], 'a malformed layout is refused');
$sv = vpn_design_save($name, ['type' => 'hub_spoke', 'hub' => $hub, 'nodes' => [$s1, $s2], 'spoke_to_spoke' => 1],
                      json_encode([$hub => [100, 200], $s1 => [9999, -5]]), 'tester');
T::ok($sv['ok'], 'a design is saved');
$row = array_values(array_filter(vpn_design_list(), fn($d) => $d['name'] === $name))[0] ?? null;
T::ok($row && $row['design']['hub'] === $hub && $row['design']['nodes'] === [$s1, $s2] && $row['design']['spoke_to_spoke'] === true && $row['design']['pairs'] === [],
    'its inputs come back normalised');
T::eq([(string)$hub => [100, 200], (string)$s1 => [720, 0]], array_map(fn($xy) => array_map('intval', $xy), $row['layout'] ?? []), 'the layout is kept, clamped to the diagram');
T::ok(!vpn_design_save($name, ['type' => 'point_to_point', 'nodes' => [$s1, $s2]], null, 'tester')['ok'], 'saving under an existing name without overwrite is refused (3.119.0)');
T::ok(vpn_design_save($name, ['type' => 'point_to_point', 'nodes' => [$s1, $s2]], null, 'tester', ['overwrite' => true, 'visibility' => 'customer_read'])['ok']
      && count(array_filter(vpn_design_list(), fn($d) => $d['name'] === $name)) === 1, 'saving under the same name with overwrite replaces it');
T::ok(!vpn_design_save('', ['type' => 'hub_spoke'], null, 'tester')['ok'] && !vpn_design_save('<b>', ['type' => 'hub_spoke'], null, 'tester')['ok'], 'a name is required and markup refused');
$id = (int)db()->query('SELECT id FROM vpn_designs WHERE name = ' . db()->quote($name))->fetchColumn();
$r = call_endpoint('vpn_designer.php', ['method' => 'GET', 'session' => $U['readonly'], 'get' => ['design' => $id]]);
T::ok($r['status'] === 200 && str_contains($r['body'], '<svg') && str_contains($r['body'], 'class="vd-node"') && !str_contains($r['body'], 'value="save"'),
    'opening a design shared with them previews it with draggable sites; read-only users cannot save');
$n = (int)db()->query('SELECT COUNT(*) FROM vpn_designs')->fetchColumn();
call_endpoint('vpn_designer.php', ['method' => 'POST', 'session' => $U['readonly'], 'post' => ['csrf' => str_repeat('d', 64), 'action' => 'save', 'design_name' => $name . 'x', 'type' => 'hub_spoke', 'hub' => $hub, 'nodes' => [$s1]]]);
call_endpoint('vpn_designer.php', ['method' => 'POST', 'session' => $U['readonly'], 'post' => ['csrf' => str_repeat('d', 64), 'action' => 'delete_design', 'design_id' => $id]]);
T::eq($n, (int)db()->query('SELECT COUNT(*) FROM vpn_designs')->fetchColumn(), 'a read-only user can neither save nor delete designs');
$r = call_endpoint('vpn_designer.php', ['method' => 'POST', 'session' => $U['admin'], 'post' => ['csrf' => str_repeat('d', 64), 'action' => 'delete_design', 'design_id' => $id]]);
T::ok(str_contains($r['body'], 'Design deleted') && !(int)db()->query("SELECT COUNT(*) FROM vpn_designs WHERE id = {$id}")->fetchColumn(), 'an administrator deletes a design');
T::ok((bool)db()->query("SELECT COUNT(*) FROM audit_log WHERE action IN ('vpn.designer.save', 'vpn.designer.delete')")->fetchColumn(), 'saving and deleting are audited');

exit(T::summary());
