<?php
/**
 * End-to-end read-only slice (provider-contract/1 checkpoint), kept as a regression suite.
 *
 * Through the real services and pages, with one synthetic OPNsense fixture (tests/fixtures/rules/opnsense-mvc.xml) and
 * one synthetic pfSense CE fixture (tests/fixtures/configs/pfsense-ce-2.7.2-synthetic.xml):
 *
 *   1. device identity: a signed check-in from each agent records family, edition and version; the registry resolves
 *      each to its provider;
 *   2. backups stored through backup storage; snapshots (opnmgr-snapshot/1) built from them;
 *   3. customer scope: a technician scoped to customer A sees A's devices and gets 404 for customer B's, in the
 *      snapshot service, the rules page and the device page; two customers with IDENTICAL private subnets stay apart;
 *   4. rule explanation: the rules page explains each rule's order, section and action, for both fixtures;
 *   5. evidence time: the page and the snapshot show the backup's time, labelled as backup time and not live state;
 *   6. denied writes: a read-only user is refused on a write endpoint; an unknown-family device is refused by the
 *      registry when the command is queued and when its agent collects it.
 *
 *   tests/lib/make_test_db.sh && DB_NAME=opnsense_fw_test php tests/readonly_slice_test.php
 */

require_once __DIR__ . '/bootstrap.php';
require_once TEST_ROOT . '/inc/bootstrap_agent.php';
require_once TEST_ROOT . '/inc/crypto.php';

$tmp = sys_get_temp_dir() . '/opnmgr-slice-' . getmypid();
mkdir($tmp, 0700, true);
// backup_storage_root() caches the setting on first use, so set it before loading backup storage.
$prevSetting = db()->query("SELECT `value` FROM settings WHERE `name` = 'backup_storage_path'")->fetchColumn();
db()->prepare("INSERT INTO settings (`name`, `value`) VALUES ('backup_storage_path', ?) ON DUPLICATE KEY UPDATE `value` = VALUES(`value`)")->execute([$tmp . '/store']);

require_once TEST_ROOT . '/inc/backup_storage.php';
require_once TEST_ROOT . '/inc/agent_commands.php';
require_once TEST_ROOT . '/inc/platform/platform.php';
require_once TEST_ROOT . '/inc/providers/snapshot.php';
require_once TEST_ROOT . '/inc/rules_viewer.php';

$made = ['users' => [], 'customers' => [], 'firewalls' => []];
register_shutdown_function(function () use (&$made, $tmp, $prevSetting) {
    $del = function (string $sql, array $ids) { foreach ($ids as $id) { try { db()->prepare($sql)->execute([$id]); } catch (Throwable $e) {} } };
    foreach (['firewall_commands', 'firewall_agents', 'agent_request_nonces', 'config_baselines', 'config_drift', 'backups', 'audit_log', 'system_logs'] as $t) {
        $del("DELETE FROM {$t} WHERE firewall_id = ?", $made['firewalls']);
    }
    $del('DELETE FROM firewalls WHERE id = ?', $made['firewalls']);
    $del('DELETE FROM user_customer_scopes WHERE user_id = ?', $made['users']);
    $del('DELETE FROM audit_log WHERE user_id = ?', $made['users']);
    $del('DELETE FROM users WHERE id = ?', $made['users']);
    $del('DELETE FROM customers WHERE id = ?', $made['customers']);
    if ($prevSetting === false) {
        db()->exec("DELETE FROM settings WHERE `name` = 'backup_storage_path'");
    } else {
        db()->prepare("UPDATE settings SET `value` = ? WHERE `name` = 'backup_storage_path'")->execute([$prevSetting]);
    }
    exec('rm -rf ' . escapeshellarg($tmp));
});

$csrf = str_repeat('c', 64);
$user = function (string $role) use (&$made, $csrf): array {
    db()->prepare('INSERT INTO users (username, password, role, is_active, totp_secret) VALUES (?, "x", ?, 1, ?)')
        ->execute(['__sl_' . $role . bin2hex(random_bytes(3)), $role, $role === 'admin' ? 'JBSWY3DPEHPK3PXP' : null]);
    $id = $made['users'][] = (int)db()->lastInsertId();
    return ['user_id' => $id, 'username' => 'u' . $id, 'role' => $role, 'session_version' => 0, 'twofa_verified' => true,
            'login_time' => time(), 'last_activity' => time(), 'last_regenerated' => time(), 'csrf_token' => $csrf];
};
$customer = function (string $name) use (&$made): int {
    db()->prepare('INSERT INTO customers (name) VALUES (?)')->execute([$name]);
    return $made['customers'][] = (int)db()->lastInsertId();
};
/** A firewall with agent credentials and no platform yet: identity comes from its agent's check-in. */
$firewall = function (string $host, int $customerId) use (&$made): array {
    $key = opnmgr_random_secret(32);
    $secret = opnmgr_random_secret(32);
    $hw = md5($host . random_bytes(6));
    db()->prepare('INSERT INTO firewalls (hostname, hardware_id, ip_address, customer_id, status, agent_api_key, agent_api_secret,
                   api_key_confirmed, api_key_issued_at) VALUES (?, ?, "198.51.100.71", ?, "online", ?, ?, 1, NOW())')
        ->execute([$host, $hw, $customerId, opnmgr_encrypt($key), opnmgr_encrypt($secret)]);
    $id = $made['firewalls'][] = (int)db()->lastInsertId();
    return ['id' => $id, 'hw' => $hw, 'key' => $key, 'secret' => $secret];
};
$checkin = function (array $fw, array $payload): array {
    $body = json_encode(array_merge(['hardware_id' => $fw['hw']], $payload));
    $ts = (string)time();
    $nonce = bin2hex(random_bytes(12));
    $sig = hash_hmac('sha256', implode("\n", ['POST', '/agent_checkin.php', $ts, $nonce, hash('sha256', $body)]), $fw['secret']);
    return call_endpoint('agent_checkin.php', ['body' => $body, 'headers' => ['X-OPNMGR-API-Key' => $fw['key'],
        'X-OPNMGR-Timestamp' => $ts, 'X-OPNMGR-Nonce' => $nonce, 'X-OPNMGR-Signature' => $sig]]);
};
$store = function (int $fwId, string $xml, string $at) use ($tmp): int {
    $f = tempnam($tmp, 'cfg');
    file_put_contents($f, $xml);
    $id = (int)store_firewall_backup($fwId, $f, 'config.xml')['backup_id'];
    db()->prepare('UPDATE backups SET uploaded_at = ?, created_at = ? WHERE id = ?')->execute([$at, $at, $id]);
    return $id;
};
$row = fn(int $id): array => db()->query('SELECT * FROM firewalls WHERE id = ' . $id)->fetch(PDO::FETCH_ASSOC);

$opnXml = (string)file_get_contents(TEST_ROOT . '/tests/fixtures/rules/opnsense-mvc.xml');
$pfXml = (string)file_get_contents(TEST_ROOT . '/tests/fixtures/configs/pfsense-ce-2.7.2-synthetic.xml');
// Customer B's firewall: the same configuration, so identical private subnets, with its own marker text.
$opnXmlB = str_replace('<hostname>rv-mvc</hostname>', '<hostname>slice-customer-b-host</hostname>', $opnXml);
$opnXmlB = str_replace('Allow trusted to web', 'CUSTOMER-B-ONLY rule', $opnXmlB);

$cA = $customer('__sl_customer_a__');
$cB = $customer('__sl_customer_b__');
$opnA = $firewall('__sl_opn_a__', $cA);
$pfA = $firewall('__sl_pf_a__', $cA);
$opnB = $firewall('__sl_opn_b__', $cB);
$unk = $firewall('__sl_unknown__', $cA);

// ===========================================================================
T::group('1. Device identity from the agents');
$r = $checkin($opnA, ['agent_version' => '1.9.9', 'opnsense_version' => '26.7.8', 'uptime' => '1 day', 'platform' => [
    'family' => 'opnsense', 'agent_flavor' => 'opnsense-plugin', 'product_version' => '26.7.8', 'base_version' => '14.3-RELEASE-p1',
    'markers' => ['opnsense_version_bin' => true, 'pfsense_globals' => false]]]);
T::eq(200, $r['status'], 'OPNsense check-in accepted');
$r = $checkin($pfA, ['agent_version' => '1.0.8', 'opnsense_version' => '2.7.2-RELEASE', 'uptime' => '1 day', 'platform' => [
    'family' => 'pfsense', 'agent_flavor' => 'pfsense-agent', 'product_version' => '2.7.2-RELEASE', 'config_version' => '23.3',
    'markers' => ['pfsense_globals' => true, 'plus_globals' => false, 'opnsense_version_bin' => false],
    'probes' => ['php' => true, 'pfssh' => true, 'pfsense_config_restore' => true]]]);
T::eq(200, $r['status'], 'pfSense check-in accepted');
$checkin($opnB, ['agent_version' => '1.9.9', 'opnsense_version' => '26.7.8', 'uptime' => '2 days', 'platform' => [
    'family' => 'opnsense', 'agent_flavor' => 'opnsense-plugin', 'product_version' => '26.7.8',
    'markers' => ['opnsense_version_bin' => true, 'pfsense_globals' => false]]]);
$o = $row($opnA['id']);
$p = $row($pfA['id']);
T::ok($o['platform_family'] === 'opnsense' && $o['platform_edition'] === null && $o['platform_os_version'] === '26.7.8'
      && $o['platform_detection_confidence'] === 'high', 'OPNsense: family, no edition, version 26.7.8, high confidence');
T::ok($p['platform_family'] === 'pfsense' && $p['platform_edition'] === 'community' && $p['platform_os_version'] === '2.7.2-RELEASE',
      'pfSense: family, edition CE, version 2.7.2-RELEASE');
T::eq('opnsense-agent', provider_resolve($o)['provider']?->id, 'the registry resolves the OPNsense firewall to the opnsense-agent provider');
T::eq('pfsense-agent', provider_resolve($p)['provider']?->id, 'and the pfSense firewall to the pfsense-agent provider');
T::eq('unknown_family', provider_resolve($row($unk['id']))['error']?->category->value, 'a firewall with no check-in has no provider: unknown_family');

// ===========================================================================
T::group('2. Backups stored, snapshots built');
$bOpnA = $store($opnA['id'], $opnXml, '2026-11-30 08:15:00');
$bPfA = $store($pfA['id'], $pfXml, '2026-11-29 22:40:00');
$bOpnB = $store($opnB['id'], $opnXmlB, '2026-11-30 09:00:00');
T::ok($bOpnA > 0 && $bPfA > 0 && $bOpnB > 0, 'backups stored through backup storage');
$sOA = provider_snapshot_for_firewall($opnA['id']);
$sPA = provider_snapshot_for_firewall($pfA['id']);
$sOB = provider_snapshot_for_firewall($opnB['id']);
T::ok($sOA['status'] === 200 && $sOA['snapshot']['ok'] && $sPA['snapshot']['ok'] && $sOB['snapshot']['ok'], 'a snapshot for each firewall from its newest backup');
T::ok($sOA['snapshot']['device']['family'] === 'opnsense' && $sOA['snapshot']['device']['recorded_family'] === 'opnsense'
      && $sPA['snapshot']['device']['edition'] === 'community' && $sPA['snapshot']['device']['os_version'] === '2.7.2-RELEASE',
      'the snapshot carries the detected identity');
T::ok($sOA['snapshot']['provenance']['backup_id'] === $bOpnA && $sPA['snapshot']['provenance']['backup_id'] === $bPfA, 'each names the backup it came from');
T::eq($cA, $sPA['snapshot']['tenant']['customer_id'], 'tenant = the firewall\'s customer');

// ===========================================================================
T::group('3. Customer scope and identical private subnets');
$admin = $user('admin');
$ro = $user('readonly');
$tech = $user('technician');
db()->prepare('INSERT INTO user_customer_scopes (user_id, customer_id) VALUES (?, ?)')->execute([$tech['user_id'], $cA]);
scope_cache_forget();
T::eq(200, provider_snapshot_for_firewall($opnA['id'], $tech['user_id'])['status'], 'a technician scoped to A gets the snapshot of A\'s firewall');
$denied = provider_snapshot_for_firewall($opnB['id'], $tech['user_id']);
T::ok($denied['status'] === 404 && $denied['snapshot'] === null, 'and 404 with nothing for customer B\'s firewall');
T::eq(404, provider_snapshot_for_firewall(2147480000, $tech['user_id'])['status'], 'the same answer as a firewall that does not exist');
$netA = array_column($sOA['snapshot']['interfaces'], 'ipv4_network', 'native_id');
$netB = array_column($sOB['snapshot']['interfaces'], 'ipv4_network', 'native_id');
T::ok($netA === $netB && array_filter($netA), 'A and B have identical private subnets (' . implode(', ', array_filter($netA)) . ')');
T::ok($sOA['snapshot']['device']['firewall_id'] !== $sOB['snapshot']['device']['firewall_id']
      && $sOA['snapshot']['tenant']['customer_id'] === $cA && $sOB['snapshot']['tenant']['customer_id'] === $cB
      && $sOA['snapshot']['snapshot_id'] !== $sOB['snapshot']['snapshot_id'], 'but each snapshot is keyed to its own device, customer and backup');
$jA = json_encode($sOA['snapshot']);
T::ok(!str_contains($jA, 'CUSTOMER-B-ONLY') && !str_contains($jA, 'slice-customer-b-host') && str_contains(json_encode($sOB['snapshot']), 'CUSTOMER-B-ONLY'),
      'nothing of B\'s configuration appears in A\'s snapshot');

$get = fn(array $s, string $page, array $q) => call_endpoint($page, ['method' => 'GET', 'session' => $s, 'get' => $q]);
$pg = $get($tech, 'rules.php', ['id' => $opnA['id']]);
T::ok($pg['status'] === 200 && str_contains($pg['body'], 'Allow trusted to web') && !str_contains($pg['body'], 'CUSTOMER-B-ONLY'),
      'rules page: the technician sees A\'s rules and none of B\'s');
$pg = $get($tech, 'rules.php', ['id' => $opnB['id']]);
T::ok($pg['status'] === 404 && !str_contains($pg['body'], 'CUSTOMER-B-ONLY'), 'and 404 for B\'s rules, nothing leaked');
$pg = $get($tech, 'rules.php', ['id' => $opnA['id'], 'q' => 'CUSTOMER-B-ONLY']);
T::ok(!str_contains($pg['body'], 'CUSTOMER-B-ONLY rule'), 'searching for B\'s rule text in A\'s page finds nothing');
$pg = $get($tech, 'firewall_details.php', ['id' => $opnB['id']]);
T::ok($pg['status'] !== 200 || !str_contains($pg['body'], '__sl_opn_b__'), 'the device page of B\'s firewall is refused to the technician');
$pg = $get($admin, 'rules.php', ['id' => $opnB['id']]);
T::ok($pg['status'] === 200 && str_contains($pg['body'], 'CUSTOMER-B-ONLY rule'), 'an unrestricted administrator sees B\'s rules on B\'s page');

// ===========================================================================
T::group('4. Rule explanation (order, section, action) for each fixture');
$pg = $get($tech, 'rules.php', ['id' => $opnA['id']]);
$body = $pg['body'];
T::ok(str_contains($body, 'class="rv-explain small"') && str_contains($body, 'Why here'), 'each rule has an explanation the user can open');
T::ok((bool)preg_match('/Rule 1 of the current \(MVC\) rules, sequence \d+; floating on [^;]+, direction [a-z]+; not quick: a later matching rule overrides it \(last match wins\); a match passes the traffic/', $body),
      'OPNsense: the floating MVC rule\'s order, sequence, scope, non-quick evaluation and action are explained');
T::ok(str_contains($body, 'Disabled: the firewall does not evaluate it.'), 'a disabled rule says it is not evaluated');
T::ok((bool)preg_match('/Rule \d+ of the current \(MVC\) rules, sequence \d+; on [^;]+, inbound; the first matching rule decides \(quick\); a match passes the traffic/', $body),
      'an interface rule: quick, first match decides');
$pg = $get($tech, 'rules.php', ['id' => $pfA['id']]);
T::ok($pg['status'] === 200 && str_contains($pg['body'], 'Rule 1 of the legacy &lt;filter&gt; rules; floating on WAN, GUEST, direction in (pfSense evaluates floating rules before interface rules); the first matching rule decides (quick); a match blocks (drops) the traffic.'),
      'pfSense: the floating block rule is explained with pfSense\'s floating-first order');
T::ok(str_contains($pg['body'], 'Rule 3 of the legacy &lt;filter&gt; rules; on GUEST, inbound; the first matching rule decides (quick); a match blocks (drops) the traffic and is logged.'),
      'pfSense: an interface block rule with logging');
$sp = $sPA['snapshot']['rules']['items'];
T::ok($sp[0]['position'] === 1 && $sp[0]['scope'] === 'floating' && $sp[0]['section'] === 'legacy' && $sp[0]['action'] === 'block',
      'the snapshot agrees with the page: rule 1, floating, legacy section, block');

// ===========================================================================
T::group('5. Evidence time is the backup time, not live state');
$pg = $get($tech, 'rules.php', ['id' => $opnA['id']]);
T::ok(str_contains($pg['body'], 'backup #' . $bOpnA . ' taken <strong>2026-11-30 08:15:00</strong> <span class="text-muted">(backup time)</span>')
      && str_contains($pg['body'], 'not the live state'), 'the page shows the backup\'s time, labelled backup time, and says it is not live state');
$prov = $sOA['snapshot']['provenance'];
T::ok($prov['source_timestamp'] === '2026-11-30 08:15:00' && str_contains($prov['source_timestamp_meaning'], 'not the live state'),
      'the snapshot\'s source timestamp is the backup time, with its meaning');
T::ok($prov['source_timestamp'] !== (string)$row($opnA['id'])['last_checkin'], 'and not the last check-in (live) time');
T::ok($prov['source_kind'] === 'vendor_config_export' && $prov['restore_verified'] === false, 'a vendor config export; restorability not claimed');

// ===========================================================================
T::group('6. Denied writes');
$post = fn(array $s, array $body) => call_endpoint('api/queue_action.php', ['method' => 'POST', 'session' => $s, 'body' => $body + ['csrf_token' => $csrf]]);
$before = (int)db()->query('SELECT COUNT(*) FROM firewall_commands WHERE firewall_id IN (' . $opnA['id'] . ',' . $unk['id'] . ')')->fetchColumn();
$r = $post($ro, ['firewall_id' => $opnA['id'], 'action' => 'service_restart', 'parameters' => ['service' => 'unbound']]);
T::eq(403, $r['status'], 'a read-only user is refused a service restart (write endpoint)');
$r = $post($admin, ['firewall_id' => $unk['id'], 'action' => 'reboot', 'parameters' => []]);
T::ok($r['status'] === 400 && str_contains((string)($r['json']['message'] ?? ''), 'only discovery reads are allowed'),
      'an administrator\'s reboot of the unknown-family firewall is refused at scheduling by the registry');
T::eq($before, (int)db()->query('SELECT COUNT(*) FROM firewall_commands WHERE firewall_id IN (' . $opnA['id'] . ',' . $unk['id'] . ')')->fetchColumn(),
      'nothing was queued by either request');
$q = queue_firewall_command($unk['id'], '/sbin/shutdown -r +1', 'reboot', ['is_raw' => false, 'action' => 'reboot', 'risk' => 'HIGH']);
T::ok(!$q['ok'] && $q['error_category'] === 'unknown_family', 'queue_firewall_command refuses it too: unknown_family');
// A row that reached the queue another way (a legacy direct insert) is stopped when the agent collects it.
db()->prepare('INSERT INTO firewall_commands (firewall_id, command, description, status, action, is_raw) VALUES (?, "/sbin/shutdown -r +1", "slice", "pending", "reboot", 0)')
    ->execute([$unk['id']]);
$cmdId = (int)db()->lastInsertId();
$r = $checkin($unk, ['agent_version' => '0.9.0', 'uptime' => '1 day']);
T::ok($r['status'] === 200 && !in_array($cmdId, array_map('intval', array_column($r['json']['queued_commands'] ?? [], 'id')), true),
      'at delivery the agent of the unknown-family firewall is not handed the reboot');
$st = db()->query('SELECT status, result FROM firewall_commands WHERE id = ' . $cmdId)->fetch(PDO::FETCH_ASSOC);
T::ok($st['status'] === 'failed' && str_contains((string)$st['result'], '(unknown_family)'), 'it is closed as failed with the unknown_family category');
$pg = $get($ro, 'firewall_details.php', ['id' => $unk['id']]);
T::ok(str_contains($pg['body'], 'id="fd-caps-h"') && str_contains($pg['body'], '[unknown_family]'), 'the device page explains why writes are unavailable');

exit(T::summary());
