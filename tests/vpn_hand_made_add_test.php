<?php
/**
 * VPN Manager (3.127.0): adding a client to a WireGuard instance that was made by hand on the firewall, from the VPN
 * client setup wizard, against the disposable database and the sanitized OPNsense 26.7 fixture. No firewall is
 * contacted.
 *
 * Proves: which instances are offered (hand-made, enabled, with a key; site-to-site instances and OPNManager's own are
 * left out) and the next free address; validation; the plan adds exactly one peer and appends it to the instance's
 * peers list and changes nothing else (DOM comparison); the client's configuration matches what is planned (its
 * public key, the pre-shared key, the instance's key, port and networks); planning the applied configuration changes
 * nothing (read-back); no private key reaches the database and the pre-shared key only encrypted; the planner refuses
 * a removed or re-keyed instance, a tampered key, another firewall, a uuid collision, and blocks an address taken in the
 * meantime; the applied peer is an ordinary hand-made peer afterwards; pfSense is refused; the wizard offers the
 * instance and the page plans the client for administrators only.
 *
 *   DB_NAME=opnsense_fw_test php tests/vpn_hand_made_add_test.php
 */

require_once __DIR__ . '/bootstrap.php';
require_once TEST_ROOT . '/inc/bootstrap_agent.php';
require_once TEST_ROOT . '/inc/auth.php';
require_once TEST_ROOT . '/inc/permissions.php';
require_once TEST_ROOT . '/inc/vpn/hand_made.php';
require_once TEST_ROOT . '/inc/vpn/remote_access.php';

if (strpos((string)db()->query('SELECT DATABASE()')->fetchColumn(), 'opnsense_fw_test') !== 0) {
    fwrite(STDERR, "Refusing: not connected to a test database\n");
    exit(2);
}
$_SESSION = ['user_id' => 1, 'username' => 'vpn-hma-test', 'role' => 'admin'];
$FIX = TEST_ROOT . '/tests/fixtures/configs';
$TMP = sys_get_temp_dir() . '/opnmgr-hma-' . getmypid();
@mkdir($TMP, 0700, true);
$FWS = [];
$savedSettings = db()->query("SELECT name, value FROM settings WHERE name IN
    ('policy_apply_lab_firewall_ids','policy_manager_source_ips','policy_max_backup_age_minutes')")->fetchAll(PDO::FETCH_KEY_PAIR);
register_shutdown_function(function () use (&$FWS, $TMP, $savedSettings) {
    foreach ($FWS as $id) {
        $tids = db()->prepare("SELECT id FROM policy_templates WHERE managed_by = 'vpn_hand_made' AND name = ?");
        $tids->execute(['VPN hand-made edits: firewall #' . $id]);
        foreach ($tids->fetchAll(PDO::FETCH_COLUMN) as $t) {
            foreach (['policy_deployments', 'policy_template_revisions'] as $tb) {
                db()->prepare("DELETE FROM {$tb} WHERE template_id = ?")->execute([$t]);
            }
            db()->prepare('DELETE FROM policy_templates WHERE id = ?')->execute([$t]);
        }
        foreach (['vpn_hand_made_secrets', 'firewall_commands', 'backups', 'audit_log', 'policy_deployment_targets', 'policy_firewall_locks', 'policy_firewall_state'] as $t) {
            db()->prepare("DELETE FROM {$t} WHERE firewall_id = ?")->execute([$id]);
        }
        db()->prepare("DELETE FROM audit_log WHERE action LIKE 'vpn.hand_made.%' AND object_id = ?")->execute([(string)$id]);
        db()->prepare('DELETE FROM firewalls WHERE id = ?')->execute([$id]);
    }
    foreach ($savedSettings as $k => $v) { db()->prepare('UPDATE settings SET value = ? WHERE name = ?')->execute([$v, $k]); }
    exec('rm -rf ' . escapeshellarg($TMP));
});
function hma_setting(string $k, string $v): void {
    db()->prepare('INSERT INTO settings (name, value) VALUES (?,?) ON DUPLICATE KEY UPDATE value = VALUES(value)')->execute([$k, $v]);
}
function hma_backup(int $id, string $xml): void {
    global $TMP;
    $path = "{$TMP}/fw{$id}-" . bin2hex(random_bytes(4)) . '.xml';
    file_put_contents($path, $xml);
    db()->prepare('INSERT INTO backups (firewall_id, backup_file, description, backup_type, file_size, storage_path, checksum_sha256, validated, uploaded_at, created_at)
                   VALUES (?,?,?,"automated",?,?,?,1,NOW() + INTERVAL ? SECOND,NOW() + INTERVAL ? SECOND)')
        ->execute([$id, basename($path), 'test', strlen($xml), $path, hash('sha256', $xml), $n = (int)db()->query("SELECT COUNT(*) FROM backups WHERE firewall_id = {$id}")->fetchColumn(), $n]);
}
function hma_fw(string $xml, string $family = 'opnsense'): int {
    global $FWS;
    $wan = '203.0.113.' . random_int(20, 200);
    $cols = ['hostname' => 'hma-' . bin2hex(random_bytes(3)) . '.example', 'ip_address' => $wan, 'wan_ip' => $wan, 'hardware_id' => bin2hex(random_bytes(16)),
             'status' => 'online', 'update_ring' => 'production', 'platform_family' => $family, 'platform_edition' => $family === 'pfsense' ? 'community' : null,
             'platform_os_version' => $family === 'pfsense' ? '2.7.2-RELEASE' : '26.7.8', 'platform_detection_confidence' => 'high',
             'platform_verified_at' => date('Y-m-d H:i:s'), 'platform_probe' => json_encode(['opnsense_config_api' => true, 'pfsense_config_restore' => true]),
             'last_checkin' => date('Y-m-d H:i:s', time() - 60)];
    db()->prepare('INSERT INTO firewalls (' . implode(',', array_keys($cols)) . ') VALUES (' . implode(',', array_fill(0, count($cols), '?')) . ')')->execute(array_values($cols));
    $id = $FWS[] = (int)db()->lastInsertId();
    hma_backup($id, $xml);
    return $id;
}
function hma_plan(int $fwId, int $depId, ?string $xml = null): array {
    $rev = (int)db()->query('SELECT revision_id FROM policy_deployments WHERE id = ' . $depId)->fetchColumn();
    $c = policy_context(platform_firewall($fwId), $rev);
    return policy_plan($xml ?? policy_base_config($fwId)['xml'], $c['ctx']);
}
function hma_doc(string $xml): DOMDocument { $d = new DOMDocument(); $d->preserveWhiteSpace = true; $d->loadXML($xml); return $d; }
function hma_node(DOMDocument $d, string $path): ?DOMElement {
    $n = (new DOMXPath($d))->query($path)->item(0);
    return $n instanceof DOMElement ? $n : null;
}
function hma_set(string $xml, string $path, array $fields): string {
    $d = hma_doc($xml);
    $c = hma_node($d, $path);
    foreach ($fields as $f => $v) {
        $n = (new DOMXPath($d))->query($f, $c)->item(0);
        while ($n->firstChild) { $n->removeChild($n->firstChild); }
        $n->appendChild($d->createTextNode($v));
    }
    return $d->saveXML();
}
function hma_text(DOMDocument $d, string $path): ?string { $n = (new DOMXPath($d))->query($path)->item(0); return $n ? $n->textContent : null; }
function hma_conf(string $config, string $key): string { return preg_match('/^' . preg_quote($key, '/') . ' = (.*)$/m', $config, $m) ? trim($m[1]) : ''; }

hma_setting('policy_manager_source_ips', '10.50.0.5');
hma_setting('policy_max_backup_age_minutes', '60');
hma_setting('policy_apply_lab_firewall_ids', '');
$U1 = '67092c0d-d2e2-4bb8-943b-dfbd40dc7837';     // the fixture's peer
$INST = 'c095d9f1-6a6e-4b58-b877-cdcb8bcb8ee4';   // the fixture's instance
$P_INST = "/opnsense/OPNsense/wireguard/server/servers/server[@uuid='{$INST}']";
$P_U1 = "/opnsense/OPNsense/wireguard/client/clients/client[@uuid='{$U1}']";
$instKeys = vpn_wg_keypair();
$home = file_get_contents("{$FIX}/opnsense-26.7-home-sanitized.xml");
$home = hma_set($home, $P_INST, ['pubkey' => $instKeys['public'], 'peer_dns' => '10.10.50.2']);
$siteToSite = hma_set($home, $P_U1, ['pubkey' => vpn_wg_keypair()['public']]);              // the peer has an endpoint: a link
$roadWarrior = hma_set($siteToSite, $P_U1, ['serveraddress' => '', 'serverport' => '']);     // a phone-style peer: a server

// ---------------------------------------------------------------------------------------------------------------------
T::group('Which instances are offered');
$fwS = hma_fw($siteToSite);
$l = vpn_hm_instances(platform_firewall($fwS));
T::ok($l['ok'] && !$l['instances'] && $l['site_to_site_skipped'] === 1 && ($l['others'][0]['reason'] ?? '') === 'site_to_site',
      'an instance whose every peer has an endpoint is a site-to-site link: not offered, listed with its reason');
$fw = hma_fw($roadWarrior);
$F = platform_firewall($fw);
$l = vpn_hm_instances($F);
$i = $l['instances'][0] ?? [];
T::ok($l['ok'] && count($l['instances']) === 1 && $i['uuid'] === $INST && $i['name'] === 'example' && $i['port'] === 51821 && $i['peer_count'] === 1,
      'a hand-made instance with a client-style peer is offered: ' . json_encode(array_diff_key($i, ['pubkey' => 1])));
T::ok($i['pool'] === '10.10.50.0/24' && $i['next_address'] === '10.10.50.3' && $i['peer_dns'] === '10.10.50.2',
      'its network, the next free address (skipping the peer .1 and the instance .2) and its client DNS');
T::eq(['10.0.0.0/24'], $l['lan_networks'], "the firewall's LAN network is known for split tunnels");
T::ok(vpn_hm_pool(['10.10.50.1']) === '10.10.50.0/24' && vpn_hm_pool(['10.9.0.1/16']) === '10.9.0.0/16' && vpn_hm_pool(['fd00::1/64']) === null,
      'an address without a prefix means its /24; IPv6-only instances have no IPv4 pool');
$disabled = hma_fw(hma_set($roadWarrior, $P_INST, ['enabled' => '0']));
T::ok(!vpn_hm_instances(platform_firewall($disabled))['instances'] && vpn_hm_instances(platform_firewall($disabled))['others'][0]['reason'] === 'disabled', 'a disabled instance is not offered');
$fwP = hma_fw(file_get_contents("{$FIX}/pfsense-ce-2.7.2-synthetic.xml"), 'pfsense');
$lp = vpn_hm_instances(platform_firewall($fwP));
T::ok(!$lp['ok'] && str_contains($lp['error'], 'OPNsense') && !vpn_hm_add_client(platform_firewall($fwP), $INST, ['name' => 'x', 'endpoint' => 'vpn.example.net'])['ok'],
      'pfSense firewalls are refused');

// ---------------------------------------------------------------------------------------------------------------------
T::group('Validation');
$base = ['name' => 'alice-laptop', 'address' => '', 'endpoint' => 'vpn.example.net', 'access' => 'full', 'dns' => '10.10.50.2'];
$err = fn(array $in, string $inst = '') => implode(' | ', vpn_hm_add_client($F, $inst ?: $INST, $in + $base)['errors']);
$deps = fn() => (int)db()->query('SELECT COUNT(*) FROM policy_deployments')->fetchColumn();
$d0 = $deps();
T::ok(str_contains($err(['name' => 'Alice laptop']), 'no spaces') && str_contains($err(['name' => '']), 'no spaces'), 'names follow OPNsense\'s mask');
T::ok(str_contains($err(['name' => 'example.net_DC']), 'already exists'), 'a name another peer has is refused');
T::ok(str_contains($err(['address' => '10.10.50.1']), "peer 'example.net_DC'") && str_contains($err(['address' => '10.10.50.2']), "instance's own address"),
      "the existing peer's address and the instance's own are refused");
T::ok(str_contains($err(['address' => '10.0.0.7']), "lan network") && str_contains($err(['address' => '10.50.0.5']), "manager's address"),
      "an address in the firewall's LAN or the manager's address is refused");
T::ok(str_contains($err(['address' => '10.10.50.300']), 'not an IPv4 address') && str_contains($err(['address' => '10.10.50.0/24']), 'not an IPv4 address'), 'malformed addresses are refused');
T::ok(str_contains($err(['endpoint' => '']), 'Endpoint') && str_contains($err(['endpoint' => 'bad host!']), 'Endpoint'), 'an endpoint is required and must be an address or host name');
T::ok(str_contains($err(['dns' => 'resolver']), 'not an IP address') && str_contains($err(['dns' => '1.1.1.1 1.0.0.1 9.9.9.9 8.8.8.8']), 'at most three'), 'DNS servers are addresses, three at most');
T::ok(str_contains($err([], '0e9f2c3a-1111-4222-8333-444455556666'), 'not a hand-made instance'), 'an unknown instance is refused');
T::ok(str_contains(implode(' ', vpn_hm_add_client(platform_firewall($fwS), $INST, $base)['errors']), 'not a hand-made instance'), 'a site-to-site instance is refused');
T::eq($d0, $deps(), 'nothing was planned by a refused request');
T::eq(0, (int)db()->query("SELECT COUNT(*) FROM vpn_hand_made_secrets WHERE firewall_id = {$fw}")->fetchColumn(), 'and no key was stored');

// ---------------------------------------------------------------------------------------------------------------------
T::group('The plan adds exactly one peer');
$r = vpn_hm_add_client($F, $INST, $base);
T::ok($r['ok'] && $r['deployment_id'] > 0 && $r['address'] === '10.10.50.3' && $r['config'] !== '', 'a client is planned with the next free address: ' . implode('; ', $r['errors']));
$cfg = $r['config'];
$priv = hma_conf($cfg, 'PrivateKey');
$psk = hma_conf($cfg, 'PresharedKey');
T::ok(hma_conf($cfg, 'Address') === '10.10.50.3/32' && hma_conf($cfg, 'PublicKey') === $instKeys['public'] && hma_conf($cfg, 'Endpoint') === 'vpn.example.net:51821'
      && hma_conf($cfg, 'AllowedIPs') === '0.0.0.0/0, ::/0' && hma_conf($cfg, 'DNS') === '10.10.50.2' && vpn_wg_valid_key($priv) && vpn_wg_valid_key($psk),
      "the configuration has the client's keys, the instance's key and port, the endpoint, full tunnel and DNS");
$dep = db()->query('SELECT d.*, t.managed_by FROM policy_deployments d JOIN policy_templates t ON t.id = d.template_id WHERE d.id = ' . (int)$r['deployment_id'])->fetch(PDO::FETCH_ASSOC);
$targets = db()->query('SELECT firewall_id FROM policy_deployment_targets WHERE deployment_id = ' . (int)$r['deployment_id'])->fetchAll(PDO::FETCH_COLUMN);
T::ok($dep['managed_by'] === 'vpn_hand_made' && array_map('intval', $targets) === [$fw], "it is a revision of the firewall's hand-made template, for that firewall only");
$p = hma_plan($fw, (int)$r['deployment_id']);
$kinds = array_map(fn($c) => $c['op'] . ' ' . $c['kind'], $p['changes']);
T::ok($p['ok'] && !$p['blockers'] && $kinds === ['create wg_peer', 'modify wg_server'],
      'the plan is clean: one new peer, and the instance\'s peers list: ' . json_encode([$p['errors'], $p['blockers'], $kinds]));
$before = hma_doc(policy_base_config($fw)['xml']);
$after = hma_doc($p['xml']);
$content = json_decode((string)db()->query('SELECT content FROM policy_template_revisions WHERE id = ' . (int)$dep['revision_id'])->fetchColumn(), true);
$peerUuid = (string)$content['components'][0]['peer_uuid'];
$P_NEW = "/opnsense/OPNsense/wireguard/client/clients/client[@uuid='{$peerUuid}']";
T::ok(preg_match('/^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/', $peerUuid) === 1 && !policy_wg_is_owned($peerUuid, policy_wg_owned_uuids($fw)),
      'the peer has a random version-4 uuid, like a peer made on the firewall');
T::ok(hma_text($after, "{$P_NEW}/name") === 'alice-laptop' && hma_text($after, "{$P_NEW}/tunneladdress") === '10.10.50.3/32'
      && hma_text($after, "{$P_NEW}/enabled") === '1' && hma_text($after, "{$P_NEW}/serveraddress") === '' && hma_text($after, "{$P_NEW}/keepalive") === '',
      'the new peer has its name, its /32, is enabled, has no endpoint (it is a client)');
T::ok(hma_text($after, "{$P_NEW}/pubkey") === vpn_wg_public_key($priv) && hma_text($after, "{$P_NEW}/psk") === $psk,
      "its public key is the configuration's private key's, its pre-shared key the configuration's");
T::eq($U1 . ',' . $peerUuid, hma_text($after, "{$P_INST}/peers"), 'it is appended to the instance\'s peers list, the existing peer kept first');
// Everything else is identical: remove the new peer and restore the peers list, then compare canonically.
$new = hma_node($after, $P_NEW);
$prev = $new->previousSibling;
if ($prev instanceof DOMText && trim($prev->data) === '') { $prev->parentNode->removeChild($prev); }
$new->parentNode->removeChild($new);
$pl = hma_node($after, "{$P_INST}/peers");
$pl->nodeValue = $U1;
T::ok($after->documentElement->C14N() === $before->documentElement->C14N(), 'nothing else in the configuration changed (instance fields, other peers, rules, NAT)');
$again = hma_plan($fw, (int)$r['deployment_id'], $p['xml']);
T::ok($again['ok'] && $again['change_count'] === 0 && !$again['blockers'], 'planning the applied configuration changes nothing (read-back verification)');
T::ok(in_array('wireguard', $p['sync_items'], true), 'the plan names the WireGuard section for HA sync');
T::ok(policy_deployment_impact($content, 1) !== '', 'a new client on a hand-made instance counts as high impact for two-person approval');

// Split tunnel: the instance's network and the LAN.
$rs = vpn_hm_add_client($F, $INST, ['name' => 'bob-phone', 'access' => 'split', 'dns' => ''] + $base);
T::ok($rs['ok'] && hma_conf($rs['config'], 'AllowedIPs') === '10.10.50.0/24, 10.0.0.0/24' && hma_conf($rs['config'], 'DNS') === ''
      && $rs['address'] === '10.10.50.3', 'a split-tunnel client routes the instance network and the LAN; no DNS when none is given (address still free: the first client is not applied)');

// ---------------------------------------------------------------------------------------------------------------------
T::group('Keys');
$dbText = json_encode([
    db()->query("SELECT content FROM policy_template_revisions WHERE id = " . (int)$dep['revision_id'])->fetchColumn(),
    db()->query("SELECT plan_json FROM policy_deployment_targets WHERE deployment_id = " . (int)$r['deployment_id'])->fetchAll(PDO::FETCH_COLUMN),
    db()->query("SELECT message, metadata FROM audit_log WHERE object_id = '{$fw}' AND action = 'vpn.hand_made.client_add'")->fetchAll(PDO::FETCH_ASSOC),
    db()->query("SELECT secret_enc FROM vpn_hand_made_secrets WHERE firewall_id = {$fw}")->fetchAll(PDO::FETCH_COLUMN),
]);
T::ok(!str_contains($dbText, $priv) && !str_contains($dbText, $psk), 'neither the private key nor the pre-shared key is stored in clear (revision, plan, audit, secret)');
T::ok(!str_contains(json_encode(policy_plan_public($p)), $psk), 'the stored plan does not carry the pre-shared key');
$sec = db()->query("SELECT secret_enc FROM vpn_hand_made_secrets WHERE firewall_id = {$fw} AND tunnel_ref = 'wg:{$peerUuid}'")->fetchColumn();
T::eq($psk, opnmgr_decrypt((string)$sec), 'the pre-shared key is stored encrypted, for the planner');
$audit = db()->query("SELECT message FROM audit_log WHERE object_id = '{$fw}' AND action = 'vpn.hand_made.client_add' ORDER BY id LIMIT 1")->fetchColumn();
T::ok(str_contains((string)$audit, 'alice-laptop') && str_contains((string)$audit, '10.10.50.3'), 'the addition is audited: ' . $audit);

// ---------------------------------------------------------------------------------------------------------------------
T::group('Refused or blocked at plan time');
$baseXml = policy_base_config($fw)['xml'];
$rev = (int)$dep['revision_id'];
$gone = hma_doc($baseXml);
$n = hma_node($gone, $P_INST);
$n->parentNode->removeChild($n);
$pg = hma_plan($fw, (int)$r['deployment_id'], $gone->saveXML());
T::ok(!$pg['ok'] && str_contains(implode(' ', $pg['errors']), 'is not in this firewall') && $pg['xml'] === null, 'a removed instance is refused; nothing is rendered');
$pk = hma_plan($fw, (int)$r['deployment_id'], hma_set($baseXml, $P_INST, ['pubkey' => vpn_wg_keypair()['public']]));
T::ok(!$pk['ok'] && str_contains(implode(' ', $pk['errors']), 'public key of this WireGuard instance changed'), 'a re-keyed instance is refused (the configuration would not connect)');
$pt = hma_plan($fw, (int)$r['deployment_id'], hma_set($baseXml, $P_U1, ['tunneladdress' => '10.10.50.0/28']));
T::ok($pt['ok'] && str_contains(implode(' ', $pt['blockers']), "peer 'example.net_DC'"), 'an address another peer routes by the time of planning blocks the plan');
$coll = hma_doc($baseXml);
$u1node = hma_node($coll, $P_U1);
$u1node->setAttribute('uuid', $peerUuid);
$pc = hma_plan($fw, (int)$r['deployment_id'], $coll->saveXML());
T::ok(!$pc['ok'] && str_contains(implode(' ', $pc['errors']), 'already has the uuid'), 'a different peer with the same uuid is refused');
db()->prepare("UPDATE vpn_hand_made_secrets SET secret_enc = ? WHERE firewall_id = ? AND tunnel_ref = ?")->execute([opnmgr_encrypt(vpn_wg_psk()), $fw, 'wg:' . $peerUuid]);
$ps = hma_plan($fw, (int)$r['deployment_id']);
T::ok(!$ps['ok'] && str_contains(implode(' ', $ps['errors']), 'pre-shared key is missing or was changed'), 'a replaced pre-shared key is refused');
db()->prepare("UPDATE vpn_hand_made_secrets SET secret_enc = ? WHERE firewall_id = ? AND tunnel_ref = ?")->execute([$sec, $fw, 'wg:' . $peerUuid]);
$fwO = hma_fw($roadWarrior);
$po = policy_plan(policy_base_config($fwO)['xml'], policy_context(platform_firewall($fwO), $rev)['ctx']);
T::ok(!$po['ok'] && str_contains(implode(' ', $po['errors']), 'another firewall'), 'the revision cannot be planned on another firewall');
T::ok(!policy_component_compat('wireguard_peer_add', 'pfsense')['supported'] && policy_component_compat('wireguard_peer_add', 'opnsense')['supported'],
      'the component is OPNsense only');

// ---------------------------------------------------------------------------------------------------------------------
T::group('After it is applied');
hma_backup($fw, $p['xml']);
$peers = vpn_hm_peers($F)['peers'];
T::ok(in_array($peerUuid, array_column($peers, 'uuid'), true), 'the new client is an ordinary hand-made peer: it can be edited or disabled like the others');
T::eq('10.10.50.4', vpn_hm_instances($F)['instances'][0]['next_address'], 'the next client gets the next address');
T::ok(vpn_hm_instances($F)['instances'][0]['peer_count'] === 2, 'the instance has two peers');

// ---------------------------------------------------------------------------------------------------------------------
T::group('Wizard and page');
$U = [];
foreach (['admin', 'readonly'] as $role) {
    db()->prepare('INSERT INTO users (username, password, role, is_active, totp_secret) VALUES (?, "x", ?, 1, "JBSWY3DPEHPK3PXP")')->execute(['__hma_' . $role . bin2hex(random_bytes(3)), $role]);
    $uid = (int)db()->lastInsertId();
    $U[$role] = ['user_id' => $uid, 'username' => 'u' . $uid, 'role' => $role, 'session_version' => 0, 'twofa_verified' => true,
                 'login_time' => time(), 'last_activity' => time(), 'last_regenerated' => time(), 'csrf_token' => str_repeat('k', 64)];
}
register_shutdown_function(function () use ($U) { foreach ($U as $uu) { db()->prepare('DELETE FROM users WHERE id = ?')->execute([$uu['user_id']]); } });
$w2 = call_endpoint('vpn_clients.php', ['method' => 'GET', 'session' => $U['admin'], 'get' => ['firewall_id' => $fw]]);
T::ok(str_contains($w2['body'], 'data-vpn-type="wg:' . $INST . '"') && str_contains($w2['body'], 'Set up on the firewall') && !str_contains($w2['body'], 'wiz-no-server'),
      'step 2 offers the hand-made instance');
$wS = call_endpoint('vpn_clients.php', ['method' => 'GET', 'session' => $U['admin'], 'get' => ['firewall_id' => $fwS]]);
T::ok(!str_contains($wS['body'], 'wiz-no-server') && str_contains($wS['body'], 'data-vpn-listed="wireguard"') && str_contains($wS['body'], 'Site-to-site link')
      && str_contains($wS['body'], 'data-no-client-server="wireguard"') && !str_contains($wS['body'], 'data-vpn-type='),
      'a site-to-site instance is listed with the reason it takes no clients, and the page says how to add a server');
T::ok(str_contains($w2['body'], 'data-not-configured="openvpn"') && str_contains($w2['body'], 'data-not-configured="ipsec"') && !str_contains($w2['body'], 'data-not-configured="wireguard"'),
      'types with nothing configured say "Not configured on this firewall yet"');
$wD = call_endpoint('vpn_clients.php', ['method' => 'GET', 'session' => $U['admin'], 'get' => ['firewall_id' => $disabled]]);
T::ok(str_contains($wD['body'], 'Disabled on the firewall') && !str_contains($wD['body'], 'data-vpn-type='), 'a disabled instance is listed as disabled, without an action');
$w3 = call_endpoint('vpn_clients.php', ['method' => 'GET', 'session' => $U['admin'], 'get' => ['firewall_id' => $fw, 'type' => 'wg:' . $INST]]);
T::ok(str_contains($w3['body'], 'action="/vpn_hand_made_client.php"') && str_contains($w3['body'], 'name="instance" value="' . $INST . '"')
      && str_contains($w3['body'], 'value="10.10.50.4"') && str_contains($w3['body'], 'id="wiz-split"') && str_contains($w3['body'], '10.0.0.0/24'),
      'step 3 posts to the hand-made client page with the instance, the next address and the split-tunnel networks');
T::ok(!str_contains($w3['body'], $instKeys['public']), 'the wizard shows no key');
$wBad = call_endpoint('vpn_clients.php', ['method' => 'GET', 'session' => $U['admin'], 'get' => ['firewall_id' => $fw, 'type' => 'wg:0e9f2c3a-1111-4222-8333-444455556666']]);
T::ok(!str_contains($wBad['body'], 'wiz-client-form'), 'an unknown instance does not open step 3');
$post = ['csrf' => str_repeat('k', 64), 'firewall_id' => $fw, 'action' => 'add_client', 'instance' => $INST,
         'name' => 'carol-tablet', 'address' => '', 'endpoint' => 'vpn.example.net', 'access' => 'full', 'dns' => ''];
$n0 = $deps();
$ro = call_endpoint('vpn_hand_made_client.php', ['session' => $U['readonly'], 'post' => $post]);
T::ok(in_array($ro['status'], [302, 403], true) && $deps() === $n0 && !str_contains($ro['body'], 'PrivateKey'), 'read-only users cannot add a client (server-side)');
$bad = call_endpoint('vpn_hand_made_client.php', ['session' => $U['admin'], 'post' => ['csrf' => 'wrong'] + $post]);
T::ok($deps() === $n0 && str_contains($bad['body'], 'CSRF'), 'a request without the CSRF token changes nothing');
$ok = call_endpoint('vpn_hand_made_client.php', ['session' => $U['admin'], 'post' => $post]);
T::ok($deps() === $n0 + 1 && str_contains($ok['body'], 'PrivateKey = ') && str_contains($ok['body'], '<svg') && str_contains($ok['body'], 'Save it now')
      && str_contains($ok['body'], 'Review the plan') && str_contains($ok['body'], '10.10.50.4'), 'an administrator gets the configuration once, with its QR code, and the plan');
T::ok(str_contains($ok['body'], 'data-client-apps="wireguard"'), 'with the WireGuard app links');
$tab = call_endpoint('firewall_details.php', ['method' => 'GET', 'session' => $U['admin'], 'get' => ['id' => $fw]]);
$tabRo = call_endpoint('firewall_details.php', ['method' => 'GET', 'session' => $U['readonly'], 'get' => ['id' => $fw]]);
T::ok(str_contains($tab['body'], 'id="hm-add-client"') && str_contains($tab['body'], '/vpn_clients.php?firewall_id=' . $fw) && !str_contains($tabRo['body'], 'hm-add-client'),
      "the firewall's VPN tab links administrators to the wizard from the hand-made peers");
$get = call_endpoint('vpn_hand_made_client.php', ['method' => 'GET', 'session' => $U['admin'], 'get' => ['firewall_id' => $fw]]);
T::ok($get['status'] === 302, 'GET sends back to the wizard');

exit(T::summary());
