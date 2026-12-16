<?php
/**
 * VPN Manager: editing WireGuard peers that were made by hand on the firewall, against the disposable database and
 * the sanitized OPNsense 26.7 fixture. No firewall is contacted.
 *
 * Proves: the list shows hand-made peers only (remote-access clients OPNManager issued are excluded); validation
 * (addresses, ports, keepalive, names, default routes, overlaps with the firewall's networks, other peers, the
 * manager and the peer's own endpoint, entries that were already there are kept); the plan changes exactly the
 * target peer and nothing else in the document (compared with DOM, not text); keys are untouched and never reach a
 * plan or the audit log; planning is idempotent; a peer that is gone, replaced (other key), owned by OPNManager or on
 * another firewall is refused at plan time; pfSense is refused; read-only users cannot plan an edit.
 *
 *   DB_NAME=opnsense_fw_test php tests/vpn_hand_made_test.php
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
$_SESSION = ['user_id' => 1, 'username' => 'vpn-hm-test', 'role' => 'admin'];
$FIX = TEST_ROOT . '/tests/fixtures/configs';
$TMP = sys_get_temp_dir() . '/opnmgr-hm-' . getmypid();
@mkdir($TMP, 0700, true);
$FWS = [];
$savedSettings = db()->query("SELECT name, value FROM settings WHERE name IN
    ('policy_apply_lab_firewall_ids','policy_manager_source_ips','policy_max_backup_age_minutes')")->fetchAll(PDO::FETCH_KEY_PAIR);
register_shutdown_function(function () use (&$FWS, $TMP, $savedSettings) {
    foreach ($FWS as $id) {
        $tids = db()->prepare("SELECT id FROM policy_templates WHERE (managed_by = 'vpn_hand_made' AND name = ?)
                                  OR id IN (SELECT template_id FROM vpn_wg_servers WHERE firewall_id = ?)");
        $tids->execute(['VPN hand-made edits: firewall #' . $id, $id]);
        foreach ($tids->fetchAll(PDO::FETCH_COLUMN) as $t) {
            foreach (['policy_deployments', 'policy_template_revisions'] as $tb) {
                db()->prepare("DELETE FROM {$tb} WHERE template_id = ?")->execute([$t]);
            }
            db()->prepare('DELETE FROM policy_templates WHERE id = ?')->execute([$t]);
        }
        db()->prepare('DELETE p FROM vpn_wg_peers p JOIN vpn_wg_servers s ON s.id = p.server_id WHERE s.firewall_id = ?')->execute([$id]);
        db()->prepare('DELETE FROM vpn_wg_servers WHERE firewall_id = ?')->execute([$id]);
        foreach (['firewall_commands', 'backups', 'audit_log', 'policy_deployment_targets', 'policy_firewall_locks', 'policy_firewall_state'] as $t) {
            db()->prepare("DELETE FROM {$t} WHERE firewall_id = ?")->execute([$id]);
        }
        db()->prepare("DELETE FROM audit_log WHERE action = 'vpn.hand_made.edit' AND object_id = ?")->execute([(string)$id]);
        db()->prepare('DELETE FROM firewalls WHERE id = ?')->execute([$id]);
    }
    foreach ($savedSettings as $k => $v) { db()->prepare('UPDATE settings SET value = ? WHERE name = ?')->execute([$v, $k]); }
    exec('rm -rf ' . escapeshellarg($TMP));
});
function hm_setting(string $k, string $v): void {
    db()->prepare('INSERT INTO settings (name, value) VALUES (?,?) ON DUPLICATE KEY UPDATE value = VALUES(value)')->execute([$k, $v]);
}
function hm_backup(int $id, string $xml): void {
    global $TMP;
    $path = "{$TMP}/fw{$id}-" . bin2hex(random_bytes(4)) . '.xml';
    file_put_contents($path, $xml);
    db()->prepare('INSERT INTO backups (firewall_id, backup_file, description, backup_type, file_size, storage_path, checksum_sha256, validated, uploaded_at, created_at)
                   VALUES (?,?,?,"automated",?,?,?,1,NOW() + INTERVAL ? SECOND,NOW() + INTERVAL ? SECOND)')
        ->execute([$id, basename($path), 'test', strlen($xml), $path, hash('sha256', $xml), $n = (int)db()->query("SELECT COUNT(*) FROM backups WHERE firewall_id = {$id}")->fetchColumn(), $n]);
}
function hm_fw(string $xml, string $family = 'opnsense'): int {
    global $FWS;
    $wan = '203.0.113.' . random_int(20, 200);
    $cols = ['hostname' => 'hm-' . bin2hex(random_bytes(3)) . '.example', 'ip_address' => $wan, 'wan_ip' => $wan, 'hardware_id' => bin2hex(random_bytes(16)),
             'status' => 'online', 'update_ring' => 'production', 'platform_family' => $family, 'platform_edition' => $family === 'pfsense' ? 'community' : null,
             'platform_os_version' => $family === 'pfsense' ? '2.7.2-RELEASE' : '26.7.8', 'platform_detection_confidence' => 'high',
             'platform_verified_at' => date('Y-m-d H:i:s'), 'platform_probe' => json_encode(['opnsense_config_api' => true, 'pfsense_config_restore' => true]),
             'last_checkin' => date('Y-m-d H:i:s', time() - 60)];
    db()->prepare('INSERT INTO firewalls (' . implode(',', array_keys($cols)) . ') VALUES (' . implode(',', array_fill(0, count($cols), '?')) . ')')->execute(array_values($cols));
    $id = $FWS[] = (int)db()->lastInsertId();
    hm_backup($id, $xml);
    return $id;
}
function hm_plan(int $fwId, int $depId, ?string $xml = null): array {
    $rev = (int)db()->query('SELECT revision_id FROM policy_deployments WHERE id = ' . $depId)->fetchColumn();
    $c = policy_context(platform_firewall($fwId), $rev);
    return policy_plan($xml ?? policy_base_config($fwId)['xml'], $c['ctx']);
}
function hm_doc(string $xml): DOMDocument { $d = new DOMDocument(); $d->preserveWhiteSpace = true; $d->loadXML($xml); return $d; }
function hm_client(DOMDocument $d, string $uuid): ?DOMElement {
    $n = (new DOMXPath($d))->query("/opnsense/OPNsense/wireguard/client/clients/client[@uuid='{$uuid}']")->item(0);
    return $n instanceof DOMElement ? $n : null;
}
function hm_field(DOMDocument $d, string $uuid, string $f): ?string {
    $c = hm_client($d, $uuid);
    if (!$c) { return null; }
    $n = (new DOMXPath($d))->query($f, $c)->item(0);
    return $n ? $n->textContent : null;
}
/** Set a field of a client in a configuration (DOM), for building fixture variants. */
function hm_with(string $xml, string $uuid, array $fields): string {
    $d = hm_doc($xml);
    $c = hm_client($d, $uuid);
    foreach ($fields as $f => $v) {
        $n = (new DOMXPath($d))->query($f, $c)->item(0);
        while ($n->firstChild) { $n->removeChild($n->firstChild); }
        $n->appendChild($d->createTextNode($v));
    }
    return $d->saveXML();
}
/** Add a copy of a client with a new uuid and fields. */
function hm_add_client(string $xml, string $fromUuid, string $newUuid, array $fields): string {
    $d = hm_doc($xml);
    $c = hm_client($d, $fromUuid);
    $copy = $c->cloneNode(true);
    if (!$copy instanceof DOMElement) { throw new RuntimeException("client {$fromUuid} could not be copied"); }
    $copy->setAttribute('uuid', $newUuid);
    $c->parentNode->appendChild($copy);
    return hm_with($d->saveXML(), $newUuid, $fields);
}

hm_setting('policy_manager_source_ips', '10.50.0.5');
hm_setting('policy_max_backup_age_minutes', '60');
hm_setting('policy_apply_lab_firewall_ids', '');
$U1 = '67092c0d-d2e2-4bb8-943b-dfbd40dc7837';   // the fixture's hand-made peer
$U2 = '1f6b2d6e-6a1c-4c55-9d0e-0b3c5c1e2a77';   // a second hand-made peer added below
$PUB = vpn_wg_keypair()['public'];
$PSK = vpn_wg_psk();
$home = file_get_contents("{$FIX}/opnsense-26.7-home-sanitized.xml");
$home = hm_with($home, $U1, ['pubkey' => $PUB, 'psk' => $PSK, 'serveraddress' => 'dc.example.net']);
$home = hm_add_client($home, $U1, $U2, ['name' => 'Branch2', 'tunneladdress' => '10.10.50.3/32,172.20.0.0/16', 'serveraddress' => '198.51.100.20',
                                        'pubkey' => vpn_wg_keypair()['public']]);

// ---------------------------------------------------------------------------------------------------------------------
T::group('Listing hand-made peers');
$fw = hm_fw($home);
$F = platform_firewall($fw);
$l = vpn_hm_peers($F);
T::ok($l['ok'] && array_column($l['peers'], 'uuid') === [$U1, $U2], 'both hand-made peers are listed: ' . json_encode(array_column($l['peers'], 'uuid')));
$p1 = $l['peers'][0];
T::ok($p1['name'] === 'example.net_DC' && $p1['tunneladdress'] === ['10.10.50.1/32', '192.168.22.0/24'] && $p1['serverport'] === '51820'
      && $p1['keepalive'] === '25' && $p1['enabled'] && $p1['instances'] === ['example'], 'with their allowed IPs, endpoint, keepalive and instance');
T::ok(!str_contains(json_encode($l), $PUB) && !str_contains(json_encode($l), $PSK), 'no key is part of the list');

// A firewall where OPNManager set up remote access: its server and clients are not hand-made.
$fwRa = hm_fw($home);
$Fra = platform_firewall($fwRa);
$ra = vpn_ra_create_server($Fra, ['name' => 'RemoteAccess', 'listen_port' => 51830, 'tunnel_cidr' => '10.66.0.0/24', 'endpoint_host' => 'vpn.example.net',
                                  'access_mode' => 'split', 'allowed_networks' => '10.0.0.0/24', 'wan_interface' => 'wan']);
$srv = vpn_ra_server($fwRa);
$cl = vpn_ra_add_client($srv, 'Alice', '');
$raPlan = hm_plan($fwRa, (int)$cl['deployment_id']);
T::ok($ra['ok'] && $cl['ok'] && $raPlan['ok'] && $raPlan['xml'], 'remote access with one client planned on a second firewall: ' . json_encode($raPlan['errors']));
hm_backup($fwRa, $raPlan['xml']);   // the firewall now has OPNManager's instance and client as well as the hand-made peers
$raClientUuid = policy_uuid((int)$srv['template_id'], policy_wg_peer_key('wg_ra', (int)$cl['client_id']));
$raDoc = hm_doc(policy_base_config($fwRa)['xml']);
T::ok(hm_client($raDoc, $raClientUuid) !== null, "the newest backup contains OPNManager's client");
T::eq([$U1, $U2], array_column(vpn_hm_peers($Fra)['peers'], 'uuid'), "OPNManager's remote-access client is not listed as hand-made");
T::ok(isset(policy_wg_owned_uuids($fwRa)[$raClientUuid]) && policy_wg_is_owned($raClientUuid, []) && !policy_wg_is_owned($U1, policy_wg_owned_uuids($fwRa)),
      'owned uuids are recognised from the database and by their version-5 form; the hand-made uuid is not');
T::ok(!vpn_hm_validate($Fra, $raClientUuid, ['name' => 'Alice', 'tunneladdress' => '10.66.0.2/32', 'enabled' => '1'])['ok'],
      "OPNManager's own client cannot be edited here");

// ---------------------------------------------------------------------------------------------------------------------
T::group('Validation');
$base = ['enabled' => '1', 'name' => 'example.net_DC', 'tunneladdress' => '10.10.50.1/32, 192.168.22.0/24', 'serveraddress' => 'dc.example.net',
         'serverport' => '51820', 'keepalive' => '25'];
$val = fn(array $in, string $u = '') => vpn_hm_validate($F, $u ?: $U1, $in + $base);
$err = fn(array $in, string $u = '') => implode(' | ', $val($in, $u)['errors']);
T::ok(str_contains($err([]), 'Nothing was changed'), 'an edit that changes nothing is refused');
T::ok($val(['tunneladdress' => '10.10.50.1/32, 192.168.22.0/24, 192.168.23.0/24'])['ok'], 'adding a free network passes: ' . $err(['tunneladdress' => '10.10.50.1/32, 192.168.22.0/24, 192.168.23.0/24']));
T::ok(str_contains($err(['tunneladdress' => '192.168.22.1/24']), 'network-aligned') && str_contains($err(['tunneladdress' => 'not-a-net']), 'not an address'),
      'misaligned or malformed networks are refused');
T::ok(str_contains($err(['tunneladdress' => '']), 'at least one'), 'an empty allowed-IPs list is refused');
T::ok(str_contains($err(['tunneladdress' => '192.168.22.0/24, 192.168.22.0/24']), 'listed twice'), 'duplicates are refused');
T::ok(str_contains($err(['serverport' => '70000']), '1 to 65535') && str_contains($err(['serverport' => '0']), '1 to 65535'), 'ports outside 1-65535 are refused');
T::ok(str_contains($err(['serveraddress' => '', 'serverport' => '51820']), 'needs an endpoint address'), 'a port without an address is refused');
T::ok(str_contains($err(['serveraddress' => 'bad host!']), 'not an IP address or host name'), 'a malformed endpoint is refused');
T::ok(str_contains($err(['keepalive' => '-5']), 'Keepalive') && str_contains($err(['keepalive' => '90000']), 'Keepalive') && $val(['keepalive' => ''])['ok'],
      'keepalive must be 0 to 86400; empty turns it off');
T::ok(str_contains($err(['name' => 'DC link']), 'no spaces') && $val(['name' => 'DC-link'])['ok'], "a new name must match OPNsense's mask");
T::ok(str_contains($err(['tunneladdress' => '10.10.50.1/32, 0.0.0.0/0']), 'default route') && str_contains($err(['tunneladdress' => '10.10.50.1/32, ::/0']), 'default route'),
      'a default route (IPv4 or IPv6) cannot be added');
T::ok(str_contains($err(['tunneladdress' => '10.10.50.1/32, 10.0.0.128/25']), "this firewall's lan network"), "a network overlapping the firewall's LAN is refused");
T::ok(str_contains($err(['tunneladdress' => '10.10.50.1/32, 172.20.5.0/24']), "'Branch2'"), "a network another peer already routes is refused");
T::ok(str_contains($err(['tunneladdress' => '10.10.50.1/32, 10.50.0.0/24']), '10.50.0.5'), "a network containing the manager's address is refused");
T::ok(str_contains($err(['serveraddress' => '198.51.100.7', 'tunneladdress' => '10.10.50.1/32, 198.51.100.0/24']), 'own endpoint'),
      "a network containing the peer's own endpoint is refused");
T::ok(str_contains($err(['name' => 'x'], '0e9f2c3a-1111-4222-8333-444455556666'), 'not a hand-made peer'), 'an unknown uuid is refused');
// Entries that were already there are kept ("unless it was already so").
$legacy = hm_with($home, $U1, ['tunneladdress' => '10.10.50.1/32,0.0.0.0/0,10.0.0.0/25']);
$fwL = hm_fw($legacy);
$vl = vpn_hm_validate(platform_firewall($fwL), $U1, ['tunneladdress' => '10.10.50.1/32, 0.0.0.0/0, 10.0.0.0/25', 'keepalive' => '40'] + $base);
T::ok($vl['ok'], 'a default route and a LAN overlap that were already there do not block an edit of something else: ' . implode('; ', $vl['errors']));
// A name with spaces made on the firewall may be kept.
$fwS = hm_fw(hm_with($home, $U1, ['name' => 'DC link']));
T::ok(vpn_hm_validate(platform_firewall($fwS), $U1, ['name' => 'DC link', 'keepalive' => '30'] + $base)['ok'], 'an existing name is kept even when OPNManager would not create it');

// ---------------------------------------------------------------------------------------------------------------------
T::group('The plan changes exactly the target peer');
$edit = ['enabled' => '1', 'name' => 'DC-link', 'tunneladdress' => '10.10.50.1/32, 192.168.22.0/24, 192.168.23.0/24', 'serveraddress' => 'dc2.example.net',
         'serverport' => '51830', 'keepalive' => '30'];
$r = vpn_hm_edit($F, $U1, $edit);
T::ok($r['ok'] && $r['deployment_id'] > 0, 'an edit is planned as a deployment: ' . implode('; ', $r['errors']));
$dep = db()->query('SELECT d.*, t.managed_by, t.name AS tname FROM policy_deployments d JOIN policy_templates t ON t.id = d.template_id WHERE d.id = ' . (int)$r['deployment_id'])->fetch(PDO::FETCH_ASSOC);
$targets = db()->query('SELECT firewall_id FROM policy_deployment_targets WHERE deployment_id = ' . (int)$r['deployment_id'])->fetchAll(PDO::FETCH_COLUMN);
T::ok($dep['managed_by'] === 'vpn_hand_made' && array_map('intval', $targets) === [$fw], "it belongs to the firewall's hand-made template and targets that firewall only");
$p = hm_plan($fw, (int)$r['deployment_id']);
T::ok($p['ok'] && !$p['blockers'] && $p['change_count'] === 1 && $p['changes'][0]['op'] === 'modify' && $p['changes'][0]['kind'] === 'wg_peer',
      'the plan is clean and has one change, a modification of a peer: ' . json_encode([$p['errors'], $p['blockers'], array_column($p['changes'], 'kind')]));
T::ok(!array_diff(array_keys($p['changes'][0]['fields']), ['enabled', 'name', 'tunneladdress', 'serveraddress', 'serverport', 'keepalive']),
      'only the editable fields appear in the change: ' . implode(', ', array_keys($p['changes'][0]['fields'])));
$before = hm_doc(policy_base_config($fw)['xml']);
$after = hm_doc($p['xml']);
T::ok(hm_field($after, $U1, 'name') === 'DC-link' && hm_field($after, $U1, 'tunneladdress') === '10.10.50.1/32,192.168.22.0/24,192.168.23.0/24'
      && hm_field($after, $U1, 'serveraddress') === 'dc2.example.net' && hm_field($after, $U1, 'serverport') === '51830'
      && hm_field($after, $U1, 'keepalive') === '30' && hm_field($after, $U1, 'enabled') === '1', 'the peer has the new values');
T::ok(hm_field($after, $U1, 'pubkey') === $PUB && hm_field($after, $U1, 'psk') === $PSK, 'its public key and preshared key are untouched');
// Every child of the peer other than the six editable fields is identical, in the same order.
$kids = function (DOMDocument $d, string $u, bool $editable) {
    $out = [];
    foreach (hm_client($d, $u)->childNodes as $c) {
        if ($c instanceof DOMElement && in_array($c->nodeName, ['enabled', 'name', 'tunneladdress', 'serveraddress', 'serverport', 'keepalive'], true) === $editable) {
            $out[] = $c->nodeName . '=' . $c->textContent;
        }
    }
    return $out;
};
T::eq($kids($before, $U1, false), $kids($after, $U1, false), 'no other field of the peer changed, none was added or removed');
// The rest of the document: put the original peer back into the new document; both must then be identical (C14N).
$orig = $after->importNode(hm_client($before, $U1), true);
$tgt = hm_client($after, $U1);
$tgt->parentNode->replaceChild($orig, $tgt);
T::ok($after->documentElement->C14N() === $before->documentElement->C14N(), 'nothing else in the configuration changed (other peers, instances, rules, aliases)');
T::ok(hm_doc($p['xml'])->documentElement->C14N() !== $before->documentElement->C14N(), '(and the comparison does see the edit itself)');
$again = hm_plan($fw, (int)$r['deployment_id'], $p['xml']);
T::ok($again['ok'] && $again['change_count'] === 0 && !$again['blockers'], 'planning against the applied configuration changes nothing (read-back verification)');
$pub = json_encode(policy_plan_public($p));
T::ok(!str_contains($pub, $PUB) && !str_contains($pub, $PSK), 'no key reaches the stored plan');
T::ok(in_array('wireguard', $p['sync_items'], true), 'the plan names the WireGuard section for HA sync');
$audit = db()->query("SELECT message, metadata FROM audit_log WHERE action = 'vpn.hand_made.edit' AND object_id = '{$fw}' ORDER BY id DESC LIMIT 1")->fetch(PDO::FETCH_ASSOC);
T::ok($audit && str_contains($audit['message'], 'example.net_DC') && str_contains((string)$audit['metadata'], '192.168.23.0/24')
      && !str_contains((string)$audit['metadata'], $PUB) && !str_contains((string)$audit['metadata'], $PSK), 'the edit is audited with before and after, without keys');
T::ok(policy_deployment_impact(json_decode((string)db()->query('SELECT content FROM policy_template_revisions WHERE id = ' . (int)$dep['revision_id'])->fetchColumn(), true), 1) !== '',
      'an edit of a hand-made tunnel counts as high impact for two-person approval');
// A second edit reuses the firewall's template.
$r2 = vpn_hm_edit($F, $U2, ['enabled' => '', 'name' => 'Branch2', 'tunneladdress' => '10.10.50.3/32, 172.20.0.0/16', 'serveraddress' => '198.51.100.20',
                            'serverport' => '51820', 'keepalive' => '25']);
$t2 = (int)db()->query('SELECT template_id FROM policy_deployments WHERE id = ' . (int)$r2['deployment_id'])->fetchColumn();
$p2 = hm_plan($fw, (int)$r2['deployment_id']);
T::ok($r2['ok'] && $t2 === (int)$dep['template_id'] && $p2['ok'] && hm_field(hm_doc($p2['xml']), $U2, 'enabled') === '0'
      && hm_field(hm_doc($p2['xml']), $U1, 'name') === 'example.net_DC',
      "disabling another peer is a new revision of the same template, and does not re-apply the earlier edit");

// ---------------------------------------------------------------------------------------------------------------------
T::group('Refused at plan time');
$baseXml = policy_base_config($fw)['xml'];
$gone = hm_doc($baseXml);
$n = hm_client($gone, $U1);
$n->parentNode->removeChild($n);
$pg = hm_plan($fw, (int)$r['deployment_id'], $gone->saveXML());
T::ok(!$pg['ok'] && str_contains(implode(' ', $pg['errors']), 'is not in this firewall') && $pg['xml'] === null, 'a peer that is no longer in the backup is refused, nothing is rendered');
$pk = hm_plan($fw, (int)$r['deployment_id'], hm_with($baseXml, $U1, ['pubkey' => vpn_wg_keypair()['public']]));
T::ok(!$pk['ok'] && str_contains(implode(' ', $pk['errors']), 'public key of this peer changed'), 'a peer replaced on the firewall (other key) is refused');
$pb = hm_plan($fw, (int)$r['deployment_id'], hm_add_client($baseXml, $U2, '2a2a2a2a-1b1b-4c4c-8d8d-3e3e3e3e3e3e', ['tunneladdress' => '192.168.23.128/25', 'name' => 'Late']));
T::ok($pb['ok'] && str_contains(implode(' ', $pb['blockers']), "'Late'"), 'a network that became taken after the edit blocks the plan when it is re-planned');
$rev = (int)$dep['revision_id'];
$ctxOther = policy_context(platform_firewall($fwL), $rev)['ctx'];
$po = policy_plan(policy_base_config($fwL)['xml'], $ctxOther);
T::ok(!$po['ok'] && str_contains(implode(' ', $po['errors']), 'another firewall'), 'the revision cannot be planned on another firewall');
// A hand-written content naming OPNManager's own client is refused by the planner, not only by the form.
$ctxOwn = policy_context($Fra, $rev)['ctx'];
$ctxOwn['content']['components'][0]['firewall_id'] = $fwRa;
$ctxOwn['content']['components'][0]['peer_uuid'] = $raClientUuid;
$ctxOwn['content']['components'][0]['pubkey_sha256'] = hash('sha256', (string)hm_field($raDoc, $raClientUuid, 'pubkey'));
$pw = policy_plan(policy_base_config($fwRa)['xml'], $ctxOwn);
T::ok(!$pw['ok'] && str_contains(implode(' ', $pw['errors']), 'created by OPNManager'), "a peer OPNManager created is refused by the planner");
$ctxBad = $ctxOwn;
$ctxBad['content']['components'][0]['peer_uuid'] = $U1;
$ctxBad['content']['components'][0]['pubkey_sha256'] = hash('sha256', $PUB);
$ctxBad['content']['components'][0]['tunneladdress'] = ['10.10.50.1/32', '0.0.0.0/0'];
$pd = policy_plan(policy_base_config($fwRa)['xml'], $ctxBad);
T::ok(str_contains(implode(' ', $pd['blockers']), 'default route'), 'the planner itself blocks a default route that was not there');
T::ok(!policy_component_compat('wireguard_peer_edit', 'pfsense')['supported'] && policy_component_compat('wireguard_peer_edit', 'opnsense')['supported'],
      'the component is OPNsense only');
$fwP = hm_fw(file_get_contents("{$FIX}/pfsense-ce-2.7.2-synthetic.xml"), 'pfsense');
T::ok(!vpn_hm_validate(platform_firewall($fwP), $U1, $edit)['ok'] && !vpn_hm_peers(platform_firewall($fwP))['peers'], 'pfSense firewalls are refused');

// ---------------------------------------------------------------------------------------------------------------------
T::group('Pages and permissions');
$U = [];
foreach (['admin', 'readonly'] as $role) {
    db()->prepare('INSERT INTO users (username, password, role, is_active, totp_secret) VALUES (?, "x", ?, 1, "JBSWY3DPEHPK3PXP")')->execute(['__hm_' . $role . bin2hex(random_bytes(3)), $role]);
    $uid = (int)db()->lastInsertId();
    $U[$role] = ['user_id' => $uid, 'username' => 'u' . $uid, 'role' => $role, 'session_version' => 0, 'twofa_verified' => true,
                 'login_time' => time(), 'last_activity' => time(), 'last_regenerated' => time(), 'csrf_token' => str_repeat('h', 64)];
}
register_shutdown_function(function () use ($U) { foreach ($U as $uu) { db()->prepare('DELETE FROM users WHERE id = ?')->execute([$uu['user_id']]); } });
$pg = call_endpoint('firewall_details.php', ['method' => 'GET', 'session' => $U['admin'], 'get' => ['id' => $fw]]);
T::ok(str_contains($pg['body'], 'WireGuard peers set up on the firewall') && str_contains($pg['body'], 'example.net_DC')
      && str_contains($pg['body'], '/vpn_hand_made.php?firewall_id=' . $fw . '&amp;uuid=' . $U1), 'the VPN tab lists hand-made peers with an Edit action');
T::ok(!str_contains($pg['body'], $PUB) && !str_contains($pg['body'], $PSK), 'the VPN tab shows no key');
$pr = call_endpoint('firewall_details.php', ['method' => 'GET', 'session' => $U['readonly'], 'get' => ['id' => $fw]]);
T::ok(str_contains($pr['body'], 'example.net_DC') && !str_contains($pr['body'], '/vpn_hand_made.php'), 'read-only users see the peers without the Edit action');
$form = call_endpoint('vpn_hand_made.php', ['method' => 'GET', 'session' => $U['admin'], 'get' => ['firewall_id' => $fw, 'uuid' => $U1]]);
T::ok(str_contains($form['body'], 'name="tunneladdress"') && str_contains($form['body'], '192.168.22.0/24') && !str_contains($form['body'], $PUB),
      'the edit form is filled from the newest backup, without keys');
$post = ['csrf' => str_repeat('h', 64), 'firewall_id' => $fw, 'uuid' => $U1, 'action' => 'edit'] + $edit;
$count = fn() => (int)db()->query('SELECT COUNT(*) FROM policy_deployments')->fetchColumn();
$n0 = $count();
$ro = call_endpoint('vpn_hand_made.php', ['session' => $U['readonly'], 'post' => $post]);
T::ok(in_array($ro['status'], [302, 403], true) && $count() === $n0, 'read-only users cannot plan an edit (server-side)');
$rg = call_endpoint('vpn_hand_made.php', ['method' => 'GET', 'session' => $U['readonly'], 'get' => ['firewall_id' => $fw, 'uuid' => $U1]]);
T::ok(in_array($rg['status'], [302, 403], true), 'nor open the edit form');
$bad = call_endpoint('vpn_hand_made.php', ['session' => $U['admin'], 'post' => ['csrf' => 'wrong'] + $post]);
T::ok($count() === $n0 && str_contains($bad['body'], 'CSRF'), 'a request without the CSRF token changes nothing');
$ad = call_endpoint('vpn_hand_made.php', ['session' => $U['admin'], 'post' => $post]);
T::ok($count() === $n0 + 1 && str_contains($ad['body'], 'Review the plan') && str_contains($ad['body'], '/policy_deploy.php?id='), 'an administrator plans the edit and is sent to the plan');
$ub = call_endpoint('vpn_hand_made.php', ['session' => $U['admin'], 'post' => ['uuid' => '0e9f2c3a-1111-4222-8333-444455556666'] + $post]);
T::ok($count() === $n0 + 1 && str_contains($ub['body'], 'not a hand-made peer'), 'an unknown uuid plans nothing');

exit(T::summary());
