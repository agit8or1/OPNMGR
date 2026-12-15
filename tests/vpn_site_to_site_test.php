<?php
/**
 * VPN Manager, increment 2 (3.96.0): WireGuard site-to-site links and coordinated (all-or-nothing) deployments,
 * against the disposable database and the sanitized OPNsense 26.7 fixtures. Agent behaviour is simulated as in
 * policy_deploy_test: command results, read-back backups, check-ins and WireGuard telemetry. No firewall is contacted.
 *
 * Proves: suggestions; one template and one coordinated deployment for both firewalls; each side renders its own
 * mirror image (addresses, keys, endpoint, routes); route-safety blockers (overlaps, manager, own WAN); both sides
 * apply together and are confirmed only after both read-backs AND a fresh handshake on both sides; a failure on one
 * side rolls the other back; no handshake before the deadline rolls both back; removal deletes both sides; the link
 * never renders on a third firewall; keys never appear in plans or audit records.
 *
 *   DB_NAME=opnsense_fw_test php tests/vpn_site_to_site_test.php
 */

require_once __DIR__ . '/bootstrap.php';
require_once TEST_ROOT . '/inc/bootstrap_agent.php';
require_once TEST_ROOT . '/inc/policy/policy.php';
require_once TEST_ROOT . '/inc/vpn/site_to_site.php';

if (strpos((string)db()->query('SELECT DATABASE()')->fetchColumn(), 'opnsense_fw_test') !== 0) {
    fwrite(STDERR, "Refusing: not connected to a test database\n");
    exit(2);
}

$_SESSION = ['user_id' => 1, 'username' => 'vpn-s2s-test', 'role' => 'admin'];
$FIX = TEST_ROOT . '/tests/fixtures/configs';
$TMP = sys_get_temp_dir() . '/opnmgr-vpn-s2s-' . getmypid();
@mkdir($TMP, 0700, true);
$FWS = [];
$saved = db()->query("SELECT name, value FROM settings WHERE name IN
    ('policy_apply_lab_firewall_ids','policy_manager_source_ips','policy_max_backup_age_minutes')")->fetchAll(PDO::FETCH_KEY_PAIR);
register_shutdown_function(function () use (&$FWS, $TMP, $saved) {
    if ($FWS) {
        $ids = implode(',', array_map('intval', $FWS));
        foreach (db()->query("SELECT template_id FROM vpn_wg_links WHERE a_firewall_id IN ({$ids}) OR b_firewall_id IN ({$ids})")->fetchAll(PDO::FETCH_COLUMN) as $t) {
            foreach (['policy_deployments', 'policy_template_revisions'] as $tb) { db()->exec("DELETE FROM {$tb} WHERE template_id = " . (int)$t); }
            db()->exec('DELETE FROM policy_templates WHERE id = ' . (int)$t);
        }
        db()->exec("DELETE FROM vpn_wg_links WHERE a_firewall_id IN ({$ids}) OR b_firewall_id IN ({$ids})");
        foreach (['firewall_commands', 'backups', 'audit_log', 'policy_deployment_targets', 'policy_firewall_locks', 'policy_firewall_state',
                  'firewall_vpn_tunnels'] as $t) {
            db()->exec("DELETE FROM {$t} WHERE firewall_id IN ({$ids})");
        }
        db()->exec("DELETE FROM firewalls WHERE id IN ({$ids})");
    }
    foreach ($saved as $k => $v) { db()->prepare('UPDATE settings SET value = ? WHERE name = ?')->execute([$v, $k]); }
    exec('rm -rf ' . escapeshellarg($TMP));
});

function s2s_setting(string $k, string $v): void {
    db()->prepare('INSERT INTO settings (name, value) VALUES (?,?) ON DUPLICATE KEY UPDATE value = VALUES(value)')->execute([$k, $v]);
}
function s2s_fw(string $wan, string $family = 'opnsense'): int {
    global $FWS;
    $cols = ['hostname' => 's2s-' . bin2hex(random_bytes(3)) . '.example', 'ip_address' => $wan, 'wan_ip' => $wan, 'hardware_id' => bin2hex(random_bytes(16)),
             'status' => 'online', 'update_ring' => 'production', 'platform_family' => $family, 'platform_os_version' => '26.7.8',
             'platform_detection_confidence' => 'high', 'platform_verified_at' => date('Y-m-d H:i:s'),
             'platform_probe' => json_encode(['opnsense_config_api' => true]), 'last_checkin' => date('Y-m-d H:i:s', time() - 60),
             'agent_version' => $family === 'pfsense' ? '1.0.1' : '1.9.1'];
    db()->prepare('INSERT INTO firewalls (' . implode(',', array_keys($cols)) . ') VALUES (' . implode(',', array_fill(0, count($cols), '?')) . ')')
        ->execute(array_values($cols));
    return $FWS[] = (int)db()->lastInsertId();
}
function s2s_backup(int $fwId, string $xml): int {
    global $TMP;
    $path = sprintf('%s/fw%d-%s.xml', $TMP, $fwId, bin2hex(random_bytes(4)));
    file_put_contents($path, $xml);
    db()->prepare('INSERT INTO backups (firewall_id, backup_file, description, backup_type, file_size, storage_path, checksum_sha256, validated, uploaded_at, created_at)
                   VALUES (?,?,?,"automated",?,?,?,1,NOW(),NOW())')->execute([$fwId, basename($path), 'test', strlen($xml), $path, hash('sha256', $xml)]);
    return (int)db()->lastInsertId();
}
function s2s_fulfil(int $backupId, string $xml): void {
    global $TMP;
    $path = "{$TMP}/upload-{$backupId}.xml";
    file_put_contents($path, $xml);
    db()->prepare('UPDATE backups SET storage_path = ?, checksum_sha256 = ?, file_size = ?, validated = 1, uploaded_at = NOW() WHERE id = ?')
        ->execute([$path, hash('sha256', $xml), strlen($xml), $backupId]);
}
function s2s_cmd(?int $id, string $result, string $status = 'completed'): void {
    db()->prepare('UPDATE firewall_commands SET status = ?, result = ?, completed_at = NOW() WHERE id = ?')->execute([$status, $result, $id]);
}
function s2s_checkin(int $fwId): void {
    db()->prepare('UPDATE firewalls SET last_checkin = DATE_ADD(NOW(), INTERVAL 5 SECOND), status = "online" WHERE id = ?')->execute([$fwId]);
}
function s2s_target(int $depId, int $fwId): array {
    $s = db()->prepare('SELECT * FROM policy_deployment_targets WHERE deployment_id = ? AND firewall_id = ?');
    $s->execute([$depId, $fwId]);
    return $s->fetch(PDO::FETCH_ASSOC) ?: [];
}
function s2s_plan(int $fwId, int $revisionId, ?string $xml = null): array {
    $c = policy_context(platform_firewall($fwId), $revisionId);
    return policy_plan($xml ?? policy_base_config($fwId)['xml'], $c['ctx']);
}
function s2s_rev(array $link): int {
    return (int)db()->query("SELECT MAX(id) FROM policy_template_revisions WHERE template_id = " . (int)$link['template_id'] . " AND status = 'published'")->fetchColumn();
}
function s2s_handshake(int $fwId, string $peerKey): void {
    db()->prepare("INSERT INTO firewall_vpn_tunnels (firewall_id, vpn_type, name, peer, status, latest_handshake, updated_at)
                   VALUES (?, 'wireguard', ?, ?, 'up', DATE_SUB(NOW(), INTERVAL 5 SECOND), DATE_ADD(NOW(), INTERVAL 2 SECOND))
                   ON DUPLICATE KEY UPDATE peer = VALUES(peer), latest_handshake = VALUES(latest_handshake), updated_at = VALUES(updated_at)")
        ->execute([$fwId, 'link-' . substr(md5($peerKey), 0, 8), $peerKey]);
}
/** Drive a coordinated deployment's targets through apply and read-back to awaiting_peers. */
function s2s_apply_and_verify(int $depId, array $fwIds): void {
    foreach ($fwIds as $f) { s2s_cmd((int)s2s_target($depId, $f)['apply_command_id'], "fetched\nOPNMGR_POLICY_APPLY=ok deadline=123"); }
    policy_reconcile();
    $revId = (int)db()->query("SELECT revision_id FROM policy_deployments WHERE id = {$depId}")->fetchColumn();
    foreach ($fwIds as $f) {
        $t = s2s_target($depId, $f);
        s2s_fulfil((int)$t['verify_backup_id'], s2s_plan($f, $revId)['xml'] ?? policy_base_config($f)['xml']);
        s2s_checkin($f);
    }
    policy_reconcile();
}

s2s_setting('policy_manager_source_ips', '10.50.0.5');
s2s_setting('policy_max_backup_age_minutes', '60');
s2s_setting('policy_apply_lab_firewall_ids', '');
$home = file_get_contents("{$FIX}/opnsense-26.7-home-sanitized.xml");
$edge = file_get_contents("{$FIX}/opnsense-26.7-edge-sanitized.xml");
// The two fixtures already have a hand-made tunnel between them (home routes 192.168.22.0/24 to its peer, edge routes
// 10.0.0.0/24 to its peer). The happy path uses networks no existing peer routes (home copy on 10.1.0.0/24, and
// 192.168.23.0/24 on the other side); the conflict itself is tested under Route safety.
$homeAlt = str_replace('<ipaddr>10.0.0.1</ipaddr>', '<ipaddr>10.1.0.1</ipaddr>', $home);

// ---------------------------------------------------------------------------------------------------------------------
T::group('Suggestions and validation');
$fa = s2s_fw('198.51.100.21');
$fb = s2s_fw('203.0.113.13');
s2s_backup($fa, $homeAlt);
s2s_backup($fb, $edge);
$A = platform_firewall($fa);
$B = platform_firewall($fb);
$sg = vpn_s2s_suggest($A, $B);
T::ok(preg_match('#^10\.255\.\d+\.\d+/30$#', $sg['tunnel_cidr']) && !in_array($sg['a_port'], [51820, 51821], true), "a free /30 and a port neither firewall uses ({$sg['tunnel_cidr']}, {$sg['a_port']})");
T::ok(in_array('10.1.0.0/24', $sg['a_networks'], true) && in_array('192.168.22.0/24', $sg['b_networks'], true) && $sg['b_endpoint'] === '203.0.113.13',
    'each side\'s LAN networks and WAN address are offered');
$good = ['name' => 'HQ-Branch', 'tunnel_cidr' => '10.255.7.0/30', 'a_port' => 51900, 'b_port' => 51900, 'a_endpoint' => 'hq.example.net', 'b_endpoint' => '203.0.113.13',
         'a_networks' => '10.1.0.0/24', 'b_networks' => '192.168.23.0/24', 'a_wan_interface' => 'wan', 'b_wan_interface' => 'wan'];
$v = vpn_s2s_validate(['tunnel_cidr' => '10.255.7.1/30', 'a_networks' => '10.1.0.0/24', 'b_networks' => '10.1.0.0/16'] + $good);
T::ok(!$v['ok'] && str_contains(implode(' ', $v['errors']), 'overlap') && str_contains(implode(' ', $v['errors']), 'aligned private /30'), 'overlapping site networks and a misaligned /30 are refused');
T::ok(!vpn_s2s_validate(['b_networks' => '0.0.0.0/0'] + $good)['ok'], 'a default route is not a site network');
T::ok(!vpn_s2s_create($A, $A, $good)['ok'], 'a firewall cannot be linked to itself');
$fp = s2s_fw('198.51.100.99', 'pfsense');
T::ok(!vpn_s2s_create($A, platform_firewall($fp), $good)['ok'], 'pfSense is refused');

// ---------------------------------------------------------------------------------------------------------------------
T::group('One template, one coordinated deployment, mirror-image plans');
$r = vpn_s2s_create($A, $B, $good);
T::ok($r['ok'] && $r['deployment_id'] > 0, 'the link is created and planned: ' . implode('; ', $r['errors']));
T::ok(!vpn_s2s_create($B, $A, $good)['ok'], 'the same two firewalls cannot be linked twice');
$link = vpn_s2s_link($r['link_id']);
$dep = policy_deployment_get($r['deployment_id']);
T::ok($dep['coordination'] === 'all_or_nothing' && count($dep['targets']) === 2, 'one deployment covers both firewalls, all or nothing');
$lc = json_decode((string)$dep['link_check'], true);
T::ok(count($lc) === 2 && $lc[0]['peer_public_key'] === $link['b_public_key'] && $lc[1]['peer_public_key'] === $link['a_public_key'], 'both sides must see the other in a handshake');
T::ok(str_starts_with($link['a_private_key_enc'], 'enc:') && str_starts_with($link['psk_enc'], 'enc:'), 'private and preshared keys are stored encrypted');
$rev = s2s_rev($link);
$pa = s2s_plan($fa, $rev);
$pb = s2s_plan($fb, $rev);
T::ok($pa['ok'] && $pb['ok'] && !$pa['blockers'] && !$pb['blockers'], 'both sides plan: ' . implode('; ', array_merge($pa['errors'], $pb['errors'], $pa['blockers'], $pb['blockers'])));
$xa = new DOMXPath(policy_dom_load($pa['xml']));
$xb = new DOMXPath(policy_dom_load($pb['xml']));
$sa = $xa->query('//OPNsense/wireguard/server/servers/server[name="HQ-Branch"]')->item(0);
$sb = $xb->query('//OPNsense/wireguard/server/servers/server[name="HQ-Branch"]')->item(0);
$ca = $xa->query('//OPNsense/wireguard/client/clients/client[name="HQ-Branch peer"]')->item(0);
$cb = $xb->query('//OPNsense/wireguard/client/clients/client[name="HQ-Branch peer"]')->item(0);
$t = fn(DOMXPath $x, $n, string $f) => $x->query($f, $n)->item(0)->textContent;
T::ok($t($xa, $sa, 'tunneladdress') === '10.255.7.1/30' && $t($xb, $sb, 'tunneladdress') === '10.255.7.2/30', 'side A takes .1, side B .2');
T::ok($t($xa, $sa, 'pubkey') === $link['a_public_key'] && $t($xa, $ca, 'pubkey') === $link['b_public_key']
      && $t($xb, $sb, 'pubkey') === $link['b_public_key'] && $t($xb, $cb, 'pubkey') === $link['a_public_key'], 'each side holds its own key and the other\'s public key');
T::ok($t($xa, $ca, 'psk') === $t($xb, $cb, 'psk') && $t($xa, $ca, 'psk') === opnmgr_decrypt($link['psk_enc']), 'both sides share the preshared key');
T::ok($t($xa, $ca, 'tunneladdress') === '10.255.7.2/32,192.168.23.0/24' && $t($xb, $cb, 'tunneladdress') === '10.255.7.1/32,10.1.0.0/24',
    "each side routes the other's transfer address and networks into the tunnel");
T::ok($t($xa, $ca, 'serveraddress') === '203.0.113.13' && $t($xa, $ca, 'serverport') === '51900' && $t($xb, $cb, 'serveraddress') === 'hq.example.net',
    'each side connects to the other\'s endpoint');
T::ok($sa instanceof DOMElement && $ca instanceof DOMElement && in_array($sa->getAttribute('uuid') === '' ? '' : $ca->getAttribute('uuid'), explode(',', $t($xa, $sa, 'peers')), true), 'the peer is attached to the instance');
T::ok(str_contains($pa['xml'], 'OPNMGR_WG_S2S_' . $link['id'] . '_REMOTE') && str_contains($pa['xml'], '<interface>wireguard</interface>'),
    'aliases for both sites and a rule letting the other site in on the WireGuard group');
T::eq(1, $xb->query('//OPNsense/wireguard/server/servers/server[name="example.net"]')->length, 'the existing instance on the edge firewall is untouched');
T::eq(0, s2s_plan($fa, $rev, $pa['xml'])['change_count'], 'side A converges');
T::eq(0, s2s_plan($fb, $rev, $pb['xml'])['change_count'], 'side B converges');
$pub = json_encode(policy_plan_public($pa)) . json_encode(policy_plan_public($pb)) . (string)db()->query('SELECT GROUP_CONCAT(plan_json) FROM policy_deployment_targets WHERE deployment_id = ' . $r['deployment_id'])->fetchColumn()
     . (string)db()->query("SELECT GROUP_CONCAT(CONCAT_WS('|', message, metadata)) FROM audit_log WHERE action LIKE 'vpn.site_to_site.%'")->fetchColumn();
T::ok(!str_contains($pub, opnmgr_decrypt($link['a_private_key_enc'])) && !str_contains($pub, opnmgr_decrypt($link['b_private_key_enc']))
      && !str_contains($pub, opnmgr_decrypt($link['psk_enc'])), 'no private or preshared key in plans, stored deployments or audit records');

$fc = s2s_fw('198.51.100.33');
s2s_backup($fc, $home);
$third = s2s_plan($fc, $rev);
T::ok(!$third['ok'] && str_contains(implode(' ', $third['errors']), 'does not belong'), 'the link never renders on a third firewall');

// ---------------------------------------------------------------------------------------------------------------------
T::group('Route safety');
$fd = s2s_fw('198.51.100.44');
$fe = s2s_fw('203.0.113.13');
s2s_backup($fd, $home);
s2s_backup($fe, $edge);
$bad = vpn_s2s_create(platform_firewall($fd), platform_firewall($fe), ['tunnel_cidr' => '10.255.8.0/30', 'a_networks' => '10.50.0.0/24, 192.168.22.128/25',
                                                                        'b_networks' => '203.0.113.0/28, 10.9.9.0/24', 'b_endpoint' => '203.0.113.13'] + $good);
$blE = implode(' | ', json_decode((string)s2s_target($bad['deployment_id'], $fe)['blockers'], true) ?: []);
$blD = implode(' | ', json_decode((string)s2s_target($bad['deployment_id'], $fd)['blockers'], true) ?: []);
T::ok(str_contains($blE, 'contains 10.50.0.5'), 'a remote network containing the manager blocks the plan');
T::ok(str_contains($blE, '192.168.22.128/25') && str_contains($blE, "overlaps this firewall's opt4 network"), "a remote network overlapping a firewall's own interface network blocks the plan");
T::ok(str_contains($blD, "contains the other site's own endpoint 203.0.113.13"), "a remote network containing the other site's endpoint blocks the plan");
$fg = s2s_fw('198.51.100.45');
$fh = s2s_fw('203.0.113.13');
s2s_backup($fg, $home);
s2s_backup($fh, $edge);
$dup = vpn_s2s_create(platform_firewall($fg), platform_firewall($fh), ['tunnel_cidr' => '10.255.9.0/30', 'a_networks' => '10.0.0.0/24'] + $good);
$blH = implode(' | ', json_decode((string)s2s_target($dup['deployment_id'], $fh)['blockers'], true) ?: []);
T::ok(str_contains($blH, "already routed to the existing WireGuard peer 'HomeFW'"), 'a network another WireGuard peer on the firewall already routes blocks the plan (two tunnels, one network)');

// ---------------------------------------------------------------------------------------------------------------------
T::group('Coordinated apply: confirmed together after the handshake');
s2s_setting('policy_apply_lab_firewall_ids', "{$fa},{$fb}");
$dep2 = policy_deployment_create($rev, [$fa, $fb], 'test', ['coordination' => 'all_or_nothing', 'link_check' => $lc]);
T::ok(policy_deployment_approve($dep2['id'])['ok'] ?? false, 'the coordinated deployment is approved');
policy_deployment_execute($dep2['id']);
T::ok(s2s_target($dep2['id'], $fa)['status'] === 'applying' && s2s_target($dep2['id'], $fb)['status'] === 'applying', 'both sides start together');
$ta = s2s_target($dep2['id'], $fa);
T::ok(strtotime($ta['recovery_deadline']) - time() >= 1700, 'with the longer coordinated recovery window');
s2s_apply_and_verify($dep2['id'], [$fa, $fb]);
T::ok(s2s_target($dep2['id'], $fa)['status'] === 'awaiting_peers' && s2s_target($dep2['id'], $fb)['status'] === 'awaiting_peers',
    'verified sides wait for each other instead of confirming');
$confirms = fn(int $f) => (int)db()->query("SELECT COUNT(*) FROM firewall_commands WHERE firewall_id = {$f} AND action = 'policy_confirm'")->fetchColumn();
policy_reconcile();
T::ok($confirms($fa) === 0 && $confirms($fb) === 0 && str_contains((string)s2s_target($dep2['id'], $fa)['detail'], 'handshake'), 'no confirm without a handshake');
s2s_handshake($fa, $link['b_public_key']);
policy_reconcile();
T::eq(0, $confirms($fa), 'a handshake on one side only is not enough');
s2s_handshake($fb, $link['a_public_key']);
policy_reconcile();
T::ok(s2s_target($dep2['id'], $fa)['status'] === 'confirming' && s2s_target($dep2['id'], $fb)['status'] === 'confirming', 'with a handshake on both sides, both are confirmed');
foreach ([$fa, $fb] as $f) { s2s_cmd((int)s2s_target($dep2['id'], $f)['confirm_command_id'], 'OPNMGR_POLICY_CONFIRM=ok'); }
policy_reconcile();
T::ok(s2s_target($dep2['id'], $fa)['status'] === 'succeeded' && s2s_target($dep2['id'], $fb)['status'] === 'succeeded'
      && policy_deployment_get($dep2['id'])['status'] === 'completed', 'both succeed and the deployment completes');

// ---------------------------------------------------------------------------------------------------------------------
T::group('Coordinated apply: one side fails, the other rolls back');
db()->exec("DELETE FROM firewall_vpn_tunnels WHERE firewall_id IN ({$fa}, {$fb})");
s2s_backup($fa, $homeAlt);   // fresh base configurations: the previous run's read-backs already contain the link
s2s_backup($fb, $edge);
$dep3 = policy_deployment_create($rev, [$fa, $fb], 'test', ['coordination' => 'all_or_nothing', 'link_check' => $lc]);
policy_deployment_approve($dep3['id']);
policy_deployment_execute($dep3['id']);
s2s_cmd((int)s2s_target($dep3['id'], $fa)['apply_command_id'], "fetched\nOPNMGR_POLICY_APPLY=ok deadline=1");
s2s_cmd((int)s2s_target($dep3['id'], $fb)['apply_command_id'], "OPNMGR_POLICY_APPLY=install_failed");
policy_reconcile();
policy_reconcile();
$a3 = s2s_target($dep3['id'], $fa);
T::ok(s2s_target($dep3['id'], $fb)['status'] === 'failed', 'the failing side is marked failed');
T::ok($a3['status'] === 'rolled_back' && (int)$a3['rollback_command_id'] > 0 && str_contains((string)$a3['detail'], 'coordinated'),
    'the side that applied is rolled back with the reason');

// ---------------------------------------------------------------------------------------------------------------------
T::group('Coordinated apply: no handshake before the deadline rolls both back');
s2s_backup($fa, $homeAlt);
s2s_backup($fb, $edge);
$dep4 = policy_deployment_create($rev, [$fa, $fb], 'test', ['coordination' => 'all_or_nothing', 'link_check' => $lc]);
policy_deployment_approve($dep4['id']);
policy_deployment_execute($dep4['id']);
s2s_apply_and_verify($dep4['id'], [$fa, $fb]);
T::ok(s2s_target($dep4['id'], $fa)['status'] === 'awaiting_peers', 'both sides verified and waiting');
db()->exec("UPDATE policy_deployment_targets SET recovery_deadline = DATE_ADD(NOW(), INTERVAL 60 SECOND) WHERE deployment_id = " . (int)$dep4['id']);
policy_reconcile();
$a4 = s2s_target($dep4['id'], $fa);
$b4 = s2s_target($dep4['id'], $fb);
T::ok($a4['status'] === 'rolled_back' && $b4['status'] === 'rolled_back' && str_contains((string)$a4['detail'], 'did not come up'),
    'with no handshake close to the deadline, both sides are rolled back');

// ---------------------------------------------------------------------------------------------------------------------
T::group('Removal');
s2s_setting('policy_apply_lab_firewall_ids', '');
$rm = vpn_s2s_remove($link);
T::ok($rm['ok'], 'removal plans a coordinated deployment');
$rev5 = s2s_rev($link);
$p5a = s2s_plan($fa, $rev5, $pa['xml']);
$p5b = s2s_plan($fb, $rev5, $pb['xml']);
$gone = fn(array $p) => !str_contains($p['xml'], 'HQ-Branch') && !str_contains($p['xml'], 'OPNMGR_WG_S2S_' . $link['id']);
T::ok($p5a['ok'] && $p5b['ok'] && $gone($p5a) && $gone($p5b), 'both sides lose the instance, peer, aliases and rules');
T::eq(1, (new DOMXPath(policy_dom_load($p5b['xml'])))->query('//OPNsense/wireguard/server/servers/server[name="example.net"]')->length, 'and keep everything else');
T::eq([], vpn_s2s_links_for($fa), 'the link is no longer listed');


// ---------------------------------------------------------------------------------------------------------------------
T::group('Pages: VPN tab and actions');
$csrf = str_repeat('s', 64);
$U = [];
foreach (['admin', 'technician', 'readonly'] as $role) {
    db()->prepare('INSERT INTO users (username, password, role, is_active, totp_secret) VALUES (?, "x", ?, 1, "JBSWY3DPEHPK3PXP")')
        ->execute(['__s2s_' . $role . bin2hex(random_bytes(3)), $role]);
    $uid = (int)db()->lastInsertId();
    $U[$role] = ['user_id' => $uid, 'username' => 'u' . $uid, 'role' => $role, 'session_version' => 0, 'twofa_verified' => true,
                 'login_time' => time(), 'last_activity' => time(), 'last_regenerated' => time(), 'csrf_token' => $csrf];
}
db()->exec("INSERT INTO customers (name) VALUES ('__s2s_cust_a'), ('__s2s_cust_b')");
$cA = (int)db()->query("SELECT id FROM customers WHERE name = '__s2s_cust_a'")->fetchColumn();
$cB = (int)db()->query("SELECT id FROM customers WHERE name = '__s2s_cust_b'")->fetchColumn();
register_shutdown_function(function () use ($U, $cA, $cB) {
    foreach ($U as $u) { db()->prepare('DELETE FROM users WHERE id = ?')->execute([$u['user_id']]); }
    db()->exec("DELETE FROM user_customer_scopes WHERE customer_id IN ({$cA}, {$cB})");
    db()->exec("UPDATE firewalls SET customer_id = NULL WHERE customer_id IN ({$cA}, {$cB})");
    db()->exec("DELETE FROM customers WHERE id IN ({$cA}, {$cB})");
});
$pg1 = s2s_fw('198.51.100.61');
$pg2 = s2s_fw('198.51.100.62');
s2s_backup($pg1, $home);
s2s_backup($pg2, $edge);
db()->exec("UPDATE firewalls SET customer_id = {$cA} WHERE id = {$pg1}");
db()->exec("UPDATE firewalls SET customer_id = {$cB} WHERE id = {$pg2}");
db()->prepare('INSERT INTO user_customer_scopes (user_id, customer_id) VALUES (?, ?)')->execute([$U['technician']['user_id'], $cA]);

$d = call_endpoint('firewall_details.php', ['method' => 'GET', 'session' => $U['admin'], 'get' => ['id' => $pg1]])['body'];
T::ok(str_contains($d, 'Site-to-site links (WireGuard)') && str_contains($d, 'name="s2s_peer"'), 'the VPN tab offers to connect to another location');
$d2 = call_endpoint('firewall_details.php', ['method' => 'GET', 'session' => $U['admin'], 'get' => ['id' => $pg1, 's2s_peer' => $pg2]])['body'];
T::ok(str_contains($d2, 'id="s2s-form"') && str_contains($d2, '192.168.22.0/24') && str_contains($d2, 'Plan the link'), 'step 2 shows settings suggested from both backups');
$dt = call_endpoint('firewall_details.php', ['method' => 'GET', 'session' => $U['technician'], 'get' => ['id' => $pg1]])['body'];
T::ok(!str_contains($dt, '<option value="' . $pg2 . '"'), "a technician is not offered another customer's firewall");
$form = ['csrf' => $csrf, 'firewall_id' => $pg1, 'action' => 'create', 'peer_id' => $pg2, 'name' => 'PageLink', 'tunnel_cidr' => '10.255.20.0/30',
         'a_port' => 51910, 'b_port' => 51910, 'a_endpoint' => '198.51.100.61', 'b_endpoint' => '203.0.113.13', 'a_wan_interface' => 'wan',
         'b_wan_interface' => 'wan', 'a_networks' => '10.0.0.0/24', 'b_networks' => '192.168.22.0/24'];
$count = fn() => (int)db()->query("SELECT COUNT(*) FROM vpn_wg_links WHERE a_firewall_id = {$pg1} AND status = 'active'")->fetchColumn();
call_endpoint('vpn_site_to_site.php', ['method' => 'POST', 'session' => $U['readonly'], 'post' => $form]);
T::eq(0, $count(), 'a read-only user cannot create a link');
call_endpoint('vpn_site_to_site.php', ['method' => 'POST', 'session' => $U['technician'], 'post' => $form]);
T::eq(0, $count(), "a technician cannot link to another customer's firewall");
call_endpoint('vpn_site_to_site.php', ['method' => 'POST', 'session' => $U['admin'], 'post' => ['csrf' => str_repeat('x', 64)] + $form]);
T::eq(0, $count(), 'a wrong CSRF token is refused');
$r = call_endpoint('vpn_site_to_site.php', ['method' => 'POST', 'session' => $U['admin'], 'post' => $form]);
T::ok($count() === 1 && str_contains($r['body'], 'Review the plan') && str_contains($r['body'], 'all or nothing'), 'an administrator plans the link for both firewalls');
$d3 = call_endpoint('firewall_details.php', ['method' => 'GET', 'session' => $U['admin'], 'get' => ['id' => $pg2]])['body'];
T::ok(str_contains($d3, 'PageLink') && str_contains($d3, '10.0.0.0/24'), "the link shows on the other firewall's VPN tab too");
$lid = (int)db()->query("SELECT id FROM vpn_wg_links WHERE a_firewall_id = {$pg1} AND status = 'active'")->fetchColumn();
call_endpoint('vpn_site_to_site.php', ['method' => 'POST', 'session' => $U['admin'], 'post' => ['csrf' => $csrf, 'firewall_id' => $pg2, 'action' => 'remove', 'link_id' => $lid]]);
T::eq(0, $count(), 'removing from either side removes the link');

exit(T::summary());
