<?php
/**
 * Firewall rule editor (roadmap policy.rules_editor), against the disposable database and the synthetic OPNsense
 * configuration tests/fixtures/rules/opnsense-edit.xml (documentation addresses only). No firewall is contacted.
 *
 * Proves, with the real code paths (inc/rules_editor.php, inc/policy/render_rules_edit.php, the policy pipeline):
 *  - a plan per operation (add, edit, enable/disable, delete, move) in the current (MVC) and legacy sections, exactly
 *    the edited rule changed (XPath and C14N), and planning again on the result changes nothing (read-back);
 *  - server-side validation: actions, interfaces and aliases that exist in the stored configuration, protocols, ports
 *    and ranges, addresses and networks, IP versions, descriptions, template-managed rules, a rule that changed since
 *    the form was opened, a rule that is gone or changed at plan time, another firewall;
 *  - the anti-lockout guard (manager source addresses, OPNsense's anti-lockout rule, unresolvable aliases, outbound
 *    check-ins), enforced by the planner itself and not only by the form;
 *  - rule changes are high impact for two-person approval; nothing is approvable or applied outside
 *    policy_apply_lab_firewall_ids or on an agent that would kill the recovery timer;
 *  - pfSense is refused; permission (template.manage), CSRF, customer scope (404) and the audit log on the pages;
 *    the preview saves nothing and escapes what it shows.
 *
 *   tests/lib/make_test_db.sh opnsense_fw_test_rules && DB_NAME=opnsense_fw_test_rules php tests/rules_editor_test.php
 */

require_once __DIR__ . '/bootstrap.php';
require_once TEST_ROOT . '/inc/bootstrap_agent.php';
require_once TEST_ROOT . '/inc/auth.php';
require_once TEST_ROOT . '/inc/permissions.php';
require_once TEST_ROOT . '/inc/rules_editor.php';

if (strpos((string)db()->query('SELECT DATABASE()')->fetchColumn(), 'opnsense_fw_test') !== 0) {
    fwrite(STDERR, "Refusing: not connected to a test database\n");
    exit(2);
}
$_SESSION = ['user_id' => 1, 'username' => 're-planner', 'role' => 'admin'];
$TMP = sys_get_temp_dir() . '/opnmgr-re-' . getmypid();
@mkdir($TMP, 0700, true);
$FWS = [];
$CUST = [];
$savedSettings = db()->query("SELECT name, value FROM settings WHERE name IN
    ('policy_apply_lab_firewall_ids','policy_manager_source_ips','policy_max_backup_age_minutes','policy_two_person')")->fetchAll(PDO::FETCH_KEY_PAIR);
register_shutdown_function(function () use (&$FWS, &$CUST, $TMP, $savedSettings) {
    foreach ($FWS as $id) {
        $tids = db()->prepare("SELECT id FROM policy_templates WHERE managed_by = 'rules_editor' AND name = ?");
        $tids->execute(['Firewall rule edits: firewall #' . $id]);
        foreach ($tids->fetchAll(PDO::FETCH_COLUMN) as $t) {
            foreach (['policy_deployments', 'policy_template_revisions'] as $tb) {
                db()->prepare("DELETE FROM {$tb} WHERE template_id = ?")->execute([$t]);
            }
            db()->prepare('DELETE FROM policy_templates WHERE id = ?')->execute([$t]);
        }
        foreach (['firewall_commands', 'backups', 'audit_log', 'policy_deployment_targets', 'policy_firewall_locks', 'policy_firewall_state'] as $t) {
            db()->prepare("DELETE FROM {$t} WHERE firewall_id = ?")->execute([$id]);
        }
        db()->prepare("DELETE FROM audit_log WHERE action = 'policy.rules_edit' AND object_id = ?")->execute([(string)$id]);
        db()->prepare('DELETE FROM firewalls WHERE id = ?')->execute([$id]);
    }
    foreach ($CUST as $c) { db()->prepare('DELETE FROM customers WHERE id = ?')->execute([$c]); }
    db()->exec("DELETE FROM settings WHERE name IN ('policy_apply_lab_firewall_ids','policy_manager_source_ips','policy_max_backup_age_minutes','policy_two_person')");
    foreach ($savedSettings as $k => $v) { db()->prepare('INSERT INTO settings (name, value) VALUES (?,?)')->execute([$k, $v]); }
    exec('rm -rf ' . escapeshellarg($TMP));
});
function re_setting(string $k, string $v): void {
    db()->prepare('INSERT INTO settings (name, value) VALUES (?,?) ON DUPLICATE KEY UPDATE value = VALUES(value)')->execute([$k, $v]);
}
function re_backup(int $id, string $xml): void {
    global $TMP;
    $path = "{$TMP}/fw{$id}-" . bin2hex(random_bytes(4)) . '.xml';
    file_put_contents($path, $xml);
    $n = (int)db()->query("SELECT COUNT(*) FROM backups WHERE firewall_id = {$id}")->fetchColumn();
    db()->prepare('INSERT INTO backups (firewall_id, backup_file, description, backup_type, file_size, storage_path, checksum_sha256, validated, uploaded_at, created_at)
                   VALUES (?,?,?,"automated",?,?,?,1,NOW() + INTERVAL ? SECOND,NOW() + INTERVAL ? SECOND)')
        ->execute([$id, basename($path), 'test', strlen($xml), $path, hash('sha256', $xml), $n, $n]);
}
function re_fw(string $xml, string $family = 'opnsense', ?int $customer = null, string $agent = '1.9.3'): int {
    global $FWS;
    $wan = '203.0.113.' . random_int(20, 40);
    $cols = ['hostname' => 're-' . bin2hex(random_bytes(3)) . '.example', 'ip_address' => $wan, 'wan_ip' => $wan, 'hardware_id' => bin2hex(random_bytes(16)),
             'status' => 'online', 'update_ring' => 'production', 'platform_family' => $family, 'platform_edition' => $family === 'pfsense' ? 'community' : null,
             'platform_os_version' => $family === 'pfsense' ? '2.7.2-RELEASE' : '26.7.8', 'platform_detection_confidence' => 'high',
             'platform_verified_at' => date('Y-m-d H:i:s'), 'platform_probe' => json_encode(['opnsense_config_api' => true, 'pfsense_config_restore' => true]),
             'last_checkin' => date('Y-m-d H:i:s', time() - 60), 'customer_id' => $customer, 'agent_version' => $agent];
    db()->prepare('INSERT INTO firewalls (' . implode(',', array_keys($cols)) . ') VALUES (' . implode(',', array_fill(0, count($cols), '?')) . ')')->execute(array_values($cols));
    $id = $FWS[] = (int)db()->lastInsertId();
    re_backup($id, $xml);
    return $id;
}
function re_plan(int $fwId, int $depId, ?string $xml = null): array {
    $rev = (int)db()->query('SELECT revision_id FROM policy_deployments WHERE id = ' . $depId)->fetchColumn();
    $c = policy_context(platform_firewall($fwId), $rev);
    return policy_plan($xml ?? policy_base_config($fwId)['xml'], $c['ctx']);
}
function re_doc(string $xml): DOMDocument { $d = new DOMDocument(); $d->preserveWhiteSpace = true; $d->loadXML($xml); return $d; }
function re_x(string $xml, string $q): ?string {
    $n = (new DOMXPath(re_doc($xml)))->query($q)->item(0);
    return $n ? $n->textContent : null;
}
function re_count(string $xml, string $q): int { return (new DOMXPath(re_doc($xml)))->query($q)->length; }
/** Set (or create) children of the element at an XPath, for fixture variants. */
function re_with(string $xml, string $q, array $fields): string {
    $d = re_doc($xml);
    $n = (new DOMXPath($d))->query($q)->item(0);
    foreach ($fields as $f => $v) {
        $c = (new DOMXPath($d))->query($f, $n)->item(0);
        if ($c === null) { $c = $n->appendChild($d->createElement($f)); }
        while ($c->firstChild) { $c->removeChild($c->firstChild); }
        $c->appendChild($d->createTextNode($v));
    }
    return $d->saveXML();
}
/** The C14N of a configuration with the given nodes taken out (to prove nothing else changed). */
function re_c14n_without(string $xml, array $queries): string {
    $d = re_doc($xml);
    foreach ($queries as $q) {
        foreach (iterator_to_array((new DOMXPath($d))->query($q)) as $n) { $n->parentNode->removeChild($n); }
    }
    foreach (iterator_to_array((new DOMXPath($d))->query('//text()[normalize-space(.) = ""]')) as $t) { $t->parentNode->removeChild($t); }
    return $d->documentElement->C14N();
}
/** A form request for an operation on the rule with $ref, fingerprint read from the newest backup. */
function re_req(array $F, string $op, string $section, string $ref, array $fields = []): array {
    $root = rules_editor_root($F);
    $rule = $root ? rules_editor_rule($root, $section, $ref) : null;
    return ['op' => $op, 'section' => $section, 'ref' => $ref, 'fingerprint' => $rule['fingerprint'] ?? ''] + $fields;
}
/** Form fields of the rule as it is (an edit starts from them). */
function re_fields(array $F, string $section, string $ref): array {
    $v = rules_editor_rule(rules_editor_root($F), $section, $ref)['values'];
    return ['rule_action' => $v['action'], 'enabled' => $v['enabled'] ? '1' : '', 'interfaces' => $v['interfaces'], 'floating' => $v['floating'] ? '1' : '',
            'quick' => $v['quick'] ? '1' : '', 'direction' => $v['direction'], 'ipprotocol' => $v['ipprotocol'], 'protocol' => $v['protocol'],
            'source' => $v['source']['net'], 'source_not' => $v['source']['not'] ? '1' : '', 'source_port' => $v['source']['port'],
            'destination' => $v['destination']['net'], 'destination_not' => $v['destination']['not'] ? '1' : '', 'destination_port' => $v['destination']['port'],
            'log' => $v['log'] ? '1' : '', 'description' => $v['description']];
}
$errs = fn(array $r) => implode(' | ', $r['errors']);

re_setting('policy_manager_source_ips', '198.51.100.5, 192.0.2.50');
re_setting('policy_max_backup_age_minutes', '60');
re_setting('policy_apply_lab_firewall_ids', '');
re_setting('policy_two_person', 'off');

$XML = file_get_contents(TEST_ROOT . '/tests/fixtures/rules/opnsense-edit.xml');
$M = fn(string $n) => '2f8b1d44-6b40-4c1f-8b3d-0000000000c' . $n;    // MVC rules c1..c7
$L1 = '1e9a0c55-7a51-4b0e-9a2c-0000000000a1';                       // legacy SSH from LAN
$L2 = 'tracker:1700000001';                                         // legacy WireGuard in (no uuid)
$L3 = '1e9a0c55-7a51-4b0e-9a2c-0000000000a3';                       // legacy DMZ to LAN (disabled)
$MR = fn(string $n) => "/opnsense/OPNsense/Firewall/Filter/rules/rule[@uuid='" . $M($n) . "']";

// ---------------------------------------------------------------------------------------------------------------------
T::group('Reading rules from the newest backup');
$fw = re_fw($XML);
$F = platform_firewall($fw);
$root = rules_editor_root($F);
T::ok($root !== null && rules_editor_sections($root) === ['mvc' => true, 'legacy' => true], 'both rule sections are found');
$r1 = rules_editor_rule($root, 'mvc', $M('1'));
T::ok($r1 && $r1['display']['source'] === 'Mgmt' && $r1['display']['destination'] === '(self)' && $r1['values']['group'] === 'wan'
      && $r1['position'] === '#1 of 4 in wan' && preg_match('/^[0-9a-f]{64}$/', $r1['fingerprint']), 'an MVC rule with its values and its position in the interface: ' . json_encode($r1['position'] ?? null));
$r2 = rules_editor_rule($root, 'legacy', $L2);
T::ok($r2 && $r2['display']['destination'] === '203.0.113.2 port 51820' && $r2['values']['log'] && $r2['values']['protocol'] === 'udp',
      'a legacy rule without a uuid is addressed by its tracker');
T::ok(rules_editor_rule($root, 'mvc', $M('6'))['values']['group'] === POLICY_RULE_EDIT_FLOATING && rules_editor_rule($root, 'mvc', $M('7'))['values']['managed'],
      'a rule on two interfaces is floating; a rule with an [opnmgr:] marker is managed by a template');
$if = rules_editor_interfaces($root);
T::ok(isset($if['wan'], $if['lan'], $if['opt1'], $if['Internal']) && !isset($if['openvpn']), 'interfaces offered: configured ones and groups; no VPN interface that is not configured');
$fwP = re_fw(file_get_contents(TEST_ROOT . '/tests/fixtures/rules/pfsense.xml'), 'pfsense');
$FP = platform_firewall($fwP);
T::ok(rules_editor_root($FP) !== null && rules_editor_sections(rules_editor_root($FP)) === ['mvc' => false, 'legacy' => true],
      'a pfSense backup is read: the <filter> section only (3.140.0; pfSense was refused before)');
T::ok(policy_component_compat('filter_rule_edit', 'pfsense')['supported'] && policy_component_compat('filter_rule_edit', 'opnsense')['supported']
      && !empty(policy_component_catalog()['filter_rule_edit']['internal']), 'the component supports OPNsense and pfSense and is internal (not in the template editor)');

// ---------------------------------------------------------------------------------------------------------------------
T::group('Server-side validation');
$add = ['op' => 'add', 'section' => 'mvc', 'placement' => 'bottom', 'rule_action' => 'pass', 'enabled' => '1', 'interfaces' => ['lan'], 'direction' => 'in',
        'ipprotocol' => 'inet', 'protocol' => 'tcp', 'source' => 'lan', 'source_port' => '', 'destination' => 'WebServers', 'destination_port' => '443',
        'log' => '', 'description' => 'LAN to web'];
$va = fn(array $in) => rules_editor_validate($F, array_replace($add, $in));
$ea = fn(array $in) => $errs($va($in));
T::ok($va([])['ok'], 'a valid new rule passes: ' . $ea([]));
$cases = [
    'action' => [['rule_action' => 'allow'], 'Action: pass, block or reject'],
    'unknown interface' => [['interfaces' => ['opt9']], "'opt9' is not an interface"],
    'no interface' => [['interfaces' => []], 'at least one interface'],
    'bad interface key' => [['interfaces' => ['LAN; rm']], 'is not an interface'],
    'unknown alias' => [['destination' => 'NoSuchAlias'], "'NoSuchAlias' is not any"],
    'port alias as address' => [['destination' => 'WebPorts'], 'is a port alias'],
    'misaligned CIDR' => [['destination' => '192.0.2.10/24'], 'not a network-aligned CIDR'],
    'malformed address' => [['destination' => '192.0.2.300'], "'192.0.2.300' is not any"],
    'IPv6 address on an IPv4 rule' => [['destination' => '2001:db8:1::10'], 'is IPv6 but the rule is for IPv4 only'],
    'IPv4 address on an IPv6 rule' => [['ipprotocol' => 'inet6', 'source' => 'any', 'destination' => '192.0.2.10'], 'is IPv4 but the rule is for IPv6 only'],
    'two values' => [['destination' => '192.0.2.10, 192.0.2.11'], 'one value'],
    'port without TCP/UDP' => [['protocol' => 'any'], 'ports need protocol TCP, UDP or TCP/UDP'],
    'port out of range' => [['destination_port' => '70000'], "'70000' is not a port"],
    'reversed range' => [['destination_port' => '9000-8000'], "'9000-8000' is not a port"],
    'address alias as port' => [['destination_port' => 'WebServers'], 'is not a port alias'],
    'unknown protocol' => [['protocol' => 'sctp', 'destination_port' => ''], 'Protocol:'],
    'ICMP on IPv6' => [['protocol' => 'icmp', 'ipprotocol' => 'inet6', 'source' => 'any', 'destination' => 'any', 'destination_port' => ''], 'ICMP is IPv4'],
    'direction any on an interface rule' => [['direction' => 'any'], 'only valid on a floating rule'],
    'IP version' => [['ipprotocol' => 'ipx'], 'IP version'],
    'description marker' => [['description' => 'x [opnmgr:tpl=1:obj=a]'], 'reserved'],
    'description control characters' => [['description' => "bad\x01"], 'printable'],
    'not any' => [['destination' => 'any', 'destination_not' => '1', 'destination_port' => ''], 'match nothing'],
    'placement' => [['placement' => 'sideways'], 'Choose where the rule goes'],
    'unknown anchor' => [['placement' => 'before:' . $M('1')], 'not in the same interface group'],
];
foreach ($cases as $what => [$in, $needle]) {
    $e = $ea($in);
    T::ok(str_contains($e, $needle), "refused: {$what} (" . $e . ')');
}
T::ok($va(['destination' => '192.0.2.0/25', 'destination_port' => '8000-8080'])['ok'] && $va(['destination' => 'lanip', 'destination_port' => 'WebPorts'])['ok']
      && $va(['interfaces' => ['Internal']])['ok'], 'a network, a port range, an interface address, a port alias and an interface group are accepted');
$vm = rules_editor_validate($F, re_req($F, 'edit', 'mvc', $M('7'), re_fields($F, 'mvc', $M('7'))));
T::ok(!$vm['ok'] && str_contains($errs($vm), 'managed by an OPNManager template'), 'a rule a template manages is refused');
$stale = re_req($F, 'toggle', 'mvc', $M('2'), ['enabled' => '']);
$stale['fingerprint'] = str_repeat('0', 64);
T::ok(str_contains($errs(rules_editor_validate($F, $stale)), 'changed in a newer backup'), 'a rule that changed since the form was opened is refused');
T::ok(str_contains($errs(rules_editor_validate($F, re_req($F, 'delete', 'mvc', '2f8b1d44-6b40-4c1f-8b3d-00000000ffff'))), 'not in the newest configuration backup'),
      'a rule that is not in the backup is refused');
T::ok(str_contains($errs(rules_editor_validate($F, re_req($F, 'edit', 'mvc', $M('2'), re_fields($F, 'mvc', $M('2'))))), 'Nothing was changed'),
      'an edit that changes nothing is refused');
$keepBuiltin = re_with($XML, $MR('2'), ['destination_net' => 'bogons']);
$fwB = re_fw($keepBuiltin);
$FB = platform_firewall($fwB);
T::ok(rules_editor_validate($FB, re_req($FB, 'edit', 'mvc', $M('2'), ['description' => 'Web servers 2'] + re_fields($FB, 'mvc', $M('2'))))['ok'],
      'a value the rule already has (a built-in alias) is kept although the editor would not offer it');

// ---------------------------------------------------------------------------------------------------------------------
T::group('Add (MVC): plan, placement, read-back');
$r = rules_editor_plan($F, array_replace($add, ['placement' => 'before:' . $M('4')]));
T::ok($r['ok'] && $r['deployment_id'] > 0, 'a new rule is planned as a deployment: ' . $errs($r));
$dep = db()->query('SELECT d.*, t.managed_by FROM policy_deployments d JOIN policy_templates t ON t.id = d.template_id WHERE d.id = ' . (int)$r['deployment_id'])->fetch(PDO::FETCH_ASSOC);
$targets = db()->query('SELECT firewall_id, status FROM policy_deployment_targets WHERE deployment_id = ' . (int)$r['deployment_id'])->fetchAll(PDO::FETCH_ASSOC);
T::ok($dep['managed_by'] === 'rules_editor' && count($targets) === 1 && (int)$targets[0]['firewall_id'] === $fw, "it belongs to the firewall's rule-editor template and targets that firewall only");
$content = json_decode((string)db()->query('SELECT content FROM policy_template_revisions WHERE id = ' . (int)$dep['revision_id'])->fetchColumn(), true);
$comp = $content['components'][0];
T::ok($comp['type'] === 'filter_rule_edit' && $comp['operation'] === 'add' && preg_match('/^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/', $comp['rule_ref']),
      'the revision holds one filter_rule_edit component with a random version-4 uuid for the new rule');
$p = re_plan($fw, (int)$r['deployment_id']);
$N = "/opnsense/OPNsense/Firewall/Filter/rules/rule[@uuid='{$comp['rule_ref']}']";
T::ok($p['ok'] && !$p['blockers'] && $p['change_count'] === 1 && $p['changes'][0]['op'] === 'create', 'the plan creates one rule: ' . json_encode([$p['errors'], $p['blockers']]));
T::ok(re_x($p['xml'], "{$N}/action") === 'pass' && re_x($p['xml'], "{$N}/interface") === 'lan' && re_x($p['xml'], "{$N}/protocol") === 'TCP'
      && re_x($p['xml'], "{$N}/source_net") === 'lan' && re_x($p['xml'], "{$N}/destination_net") === 'WebServers' && re_x($p['xml'], "{$N}/destination_port") === '443'
      && re_x($p['xml'], "{$N}/enabled") === '1' && re_x($p['xml'], "{$N}/description") === 'LAN to web', 'the new rule has the values (XPath)');
T::ok(re_x($p['xml'], "{$N}/sequence") === '50' && ($p['changes'][0]['fields']['position'][1] ?? '') === '#1 of 3 in lan',
      'it is placed before "LAN out" (sequence 100) with a sequence number below it in its interface: ' . re_x($p['xml'], "{$N}/sequence"));
T::ok(re_c14n_without($p['xml'], [$N]) === re_c14n_without(policy_base_config($fw)['xml'], []), 'nothing else in the configuration changed (C14N)');
T::ok(in_array('rules', $p['sync_items'], true), 'the plan names the rules section for HA sync');
$again = re_plan($fw, (int)$r['deployment_id'], $p['xml']);
T::ok($again['ok'] && $again['change_count'] === 0 && !$again['blockers'], 'planning again on the result changes nothing (read-back verification)');
$audit = db()->query("SELECT message, metadata, success FROM audit_log WHERE action = 'policy.rules_edit' AND object_id = '{$fw}' ORDER BY id DESC LIMIT 1")->fetch(PDO::FETCH_ASSOC);
T::ok($audit && (int)$audit['success'] === 1 && str_contains($audit['message'], 'deployment #' . $r['deployment_id']) && str_contains((string)$audit['metadata'], 'LAN to web'),
      'the planned change is audited with what changes');
T::ok(policy_deployment_impact($content, 1) === 'a change to firewall rules', 'a rule change is high impact for two-person approval');

// ---------------------------------------------------------------------------------------------------------------------
T::group('Edit, enable/disable, delete, move (MVC)');
$e = rules_editor_plan($F, re_req($F, 'edit', 'mvc', $M('4'), array_replace(re_fields($F, 'mvc', $M('4')), ['description' => 'LAN out (edited)', 'log' => '1'])));
$ep = re_plan($fw, (int)$e['deployment_id']);
T::ok($e['ok'] && $ep['ok'] && $ep['change_count'] === 1 && array_keys($ep['changes'][0]['fields']) === ['log', 'description']
      && re_x($ep['xml'], $MR('4') . '/description') === 'LAN out (edited)' && re_x($ep['xml'], $MR('4') . '/log') === '1'
      && re_x($ep['xml'], $MR('4') . '/gateway') === 'WAN_GW' && re_x($ep['xml'], $MR('4') . '/sequence') === '100',
      'edit: only the changed fields are written; the gateway and position are kept: ' . $errs($e) . json_encode($ep['changes'][0]['fields'] ?? []));
T::ok(re_c14n_without($ep['xml'], [$MR('4')]) === re_c14n_without(policy_base_config($fw)['xml'], [$MR('4')]), 'nothing but that rule changed (C14N)');
T::ok(re_plan($fw, (int)$e['deployment_id'], $ep['xml'])['change_count'] === 0, 'and planning again on the result changes nothing');
$t = rules_editor_plan($F, re_req($F, 'toggle', 'mvc', $M('5'), ['enabled' => '1']));
$tp = re_plan($fw, (int)$t['deployment_id']);
T::ok($t['ok'] && $tp['ok'] && re_x($tp['xml'], $MR('5') . '/enabled') === '1' && $tp['changes'][0]['fields'] === ['enabled' => ['no', 'yes']]
      && re_plan($fw, (int)$t['deployment_id'], $tp['xml'])['change_count'] === 0, 'enable: the rule is enabled, nothing else; idempotent: ' . $errs($t));
$d = rules_editor_plan($F, re_req($F, 'delete', 'mvc', $M('2')));
$dp = re_plan($fw, (int)$d['deployment_id']);
$dAgain = re_plan($fw, (int)$d['deployment_id'], $dp['xml']);
T::ok($d['ok'] && $dp['ok'] && re_count($dp['xml'], $MR('2')) === 0 && $dp['changes'][0]['op'] === 'delete' && re_count($dp['xml'], '//Filter/rules/rule') === 6
      && $dAgain['ok'] && $dAgain['change_count'] === 0, 'delete: exactly that rule is removed; planning again on the result changes nothing: ' . $errs($d));
$mv = rules_editor_plan($F, re_req($F, 'move', 'mvc', $M('2'), ['placement' => 'before:' . $M('1')]));
$mp = re_plan($fw, (int)$mv['deployment_id']);
T::ok($mv['ok'] && $mp['ok'] && re_x($mp['xml'], $MR('2') . '/sequence') === '50' && $mp['changes'][0]['fields']['position'] === ['#3 of 4 in wan', '#1 of 4 in wan']
      && re_plan($fw, (int)$mv['deployment_id'], $mp['xml'])['change_count'] === 0,
      'move: "Web servers" goes before "Allow manager" (sequence 50, below 100 in WAN); idempotent: ' . $errs($mv) . json_encode($mp['changes'][0]['fields'] ?? []));
// No free sequence number: the section is renumbered, order kept.
$dense = $XML;
foreach (['6' => 1, '1' => 2, '7' => 3, '2' => 4, '3' => 5, '4' => 6, '5' => 7] as $k => $seq) { $dense = re_with($dense, $MR($k), ['sequence' => (string)$seq]); }
$fwD = re_fw($dense);
$FD = platform_firewall($fwD);
$rn = rules_editor_plan($FD, re_req($FD, 'move', 'mvc', $M('3'), ['placement' => 'before:' . $M('2')]));
$rp = re_plan($fwD, (int)$rn['deployment_id']);
$seqs = [];
foreach (['1', '7', '3', '2'] as $k) { $seqs[] = (int)re_x($rp['xml'], $MR($k) . '/sequence'); }
T::ok($rn['ok'] && $rp['ok'] && $seqs === [100, 200, 300, 400] && re_x($rp['xml'], $MR('6') . '/sequence') === '1' && re_x($rp['xml'], $MR('4') . '/sequence') === '6'
      && (bool)array_filter($rp['warnings'], fn($w) => str_contains($w, 'renumbered')) && re_plan($fwD, (int)$rn['deployment_id'], $rp['xml'])['change_count'] === 0,
      'without a free sequence number only that interface is renumbered, in its new order (with a warning); other interfaces keep theirs; idempotent: ' . json_encode($seqs));

// ---------------------------------------------------------------------------------------------------------------------
T::group('Legacy section');
$le = rules_editor_plan($F, re_req($F, 'edit', 'legacy', $L2, array_replace(re_fields($F, 'legacy', $L2), ['destination_port' => '51821', 'description' => 'Legacy WireGuard 2'])));
$lp = re_plan($fw, (int)$le['deployment_id']);
$LR = "/opnsense/filter/rule[tracker='1700000001']";
T::ok($le['ok'] && $lp['ok'] && re_x($lp['xml'], "{$LR}/destination/port") === '51821' && re_x($lp['xml'], "{$LR}/destination/address") === '203.0.113.2'
      && re_count($lp['xml'], "{$LR}/log") === 1 && re_x($lp['xml'], "{$LR}/descr") === 'Legacy WireGuard 2' && re_x($lp['xml'], "{$LR}/protocol") === 'udp'
      && re_plan($fw, (int)$le['deployment_id'], $lp['xml'])['change_count'] === 0, 'edit by tracker: port and description changed, log kept; idempotent: ' . $errs($le));
$lt = rules_editor_plan($F, re_req($F, 'toggle', 'legacy', $L3, ['enabled' => '1']));
$ltp = re_plan($fw, (int)$lt['deployment_id']);
T::ok($lt['ok'] && $ltp['ok'] && re_count($ltp['xml'], "/opnsense/filter/rule[@uuid='{$L3}']/disabled") === 0
      && re_plan($fw, (int)$lt['deployment_id'], $ltp['xml'])['change_count'] === 0, 'enable a legacy rule: <disabled> is removed: ' . $errs($lt));
$la = rules_editor_plan($F, ['op' => 'add', 'section' => 'legacy', 'placement' => 'top', 'rule_action' => 'block', 'enabled' => '1', 'interfaces' => ['opt1'],
                             'direction' => 'in', 'ipprotocol' => 'inet', 'protocol' => 'tcp', 'source' => 'opt1', 'destination' => '192.0.2.0/24',
                             'destination_port' => '445', 'log' => '1', 'description' => 'DMZ no SMB']);
$lap = re_plan($fw, (int)$la['deployment_id']);
$lref = json_decode((string)db()->query('SELECT r.content FROM policy_template_revisions r JOIN policy_deployments d ON d.revision_id = r.id WHERE d.id = ' . (int)$la['deployment_id'])->fetchColumn(), true)['components'][0]['rule_ref'];
$rules = iterator_to_array((new DOMXPath(re_doc((string)$lap['xml'])))->query('/opnsense/filter/rule'));
$order = array_map(fn($n) => $n->getAttribute('uuid') ?: 'tracker', $rules);
T::ok($la['ok'] && $lap['ok'] && $order === [$L1, 'tracker', $lref, $L3] && re_x($lap['xml'], "/opnsense/filter/rule[@uuid='{$lref}']/destination/address") === '192.0.2.0/24'
      && re_x($lap['xml'], "/opnsense/filter/rule[@uuid='{$lref}']/type") === 'block' && re_plan($fw, (int)$la['deployment_id'], $lap['xml'])['change_count'] === 0,
      'add to the legacy section at the top of its interface: placed before the first opt1 rule in document order: ' . json_encode($order) . $errs($la));
$ld = rules_editor_plan($F, re_req($F, 'delete', 'legacy', $L3));
$ldp = re_plan($fw, (int)$ld['deployment_id']);
T::ok($ld['ok'] && re_count($ldp['xml'], "/opnsense/filter/rule[@uuid='{$L3}']") === 0 && re_count($ldp['xml'], '/opnsense/filter/rule') === 2, 'delete a legacy rule');

// ---------------------------------------------------------------------------------------------------------------------
T::group('pfSense (3.140.0)');
$PR = fn(string $t) => "/pfsense/filter/rule[tracker='{$t}']";
$pa = rules_editor_plan($FP, ['op' => 'add', 'section' => 'legacy', 'placement' => 'top', 'rule_action' => 'block', 'enabled' => '1', 'interfaces' => ['lan'],
                              'direction' => 'in', 'ipprotocol' => 'inet', 'protocol' => 'tcp', 'source' => 'lan', 'destination' => 'any',
                              'destination_port' => '23', 'log' => '1', 'description' => 'LAN no telnet']);
$pref = json_decode((string)db()->query('SELECT r.content FROM policy_template_revisions r JOIN policy_deployments d ON d.revision_id = r.id WHERE d.id = ' . (int)$pa['deployment_id'])->fetchColumn(), true)['components'][0]['rule_ref'] ?? '';
T::ok($pa['ok'] && preg_match('/^tracker:(\d{10,12})$/', $pref, $pm), 'a new pfSense rule is referenced by a new tracker, not a uuid: ' . $pref . ' ' . $errs($pa));
$pt = $pm[1] ?? '0';
$pap = re_plan($fwP, (int)$pa['deployment_id']);
$NP = $PR($pt);
T::ok($pap['ok'] && !$pap['blockers'] && $pap['change_count'] === 1 && re_count($pap['xml'], $NP) === 1 && re_count($pap['xml'], '/pfsense/filter/rule[@uuid]') === 0
      && re_x($pap['xml'], "{$NP}/type") === 'block' && re_x($pap['xml'], "{$NP}/interface") === 'lan' && re_x($pap['xml'], "{$NP}/destination/port") === '23'
      && re_count($pap['xml'], "{$NP}/destination/any") === 1 && re_count($pap['xml'], "{$NP}/log") === 1 && re_x($pap['xml'], "{$NP}/descr") === 'LAN no telnet'
      && re_x($pap['xml'], "{$NP}/created/username") === 'OPNManager',
      'the plan adds it with a <tracker>, a <created> stamp and no XML attribute (pfSense drops them): ' . json_encode([$pap['errors'], $pap['blockers']]));
sleep(1);   // a render one second later: approval re-renders the plan and compares it with the approved one
T::ok(re_x($pap['xml'], "{$NP}/created/time") === $pt && re_plan($fwP, (int)$pa['deployment_id'])['xml'] === $pap['xml'],
      'the plan renders the same every time: the <created> stamp is the tracker, not the clock (3.141.1: approval re-planned forever)');
$porder = array_map(fn($n) => (string)(new DOMXPath($n->ownerDocument))->query('tracker', $n)->item(0)?->textContent, iterator_to_array((new DOMXPath(re_doc((string)$pap['xml'])))->query('/pfsense/filter/rule')));
T::ok(array_search($pt, $porder, true) < array_search('1700000102', $porder, true), 'placed at the top of LAN, before "LAN to resolvers": ' . json_encode($porder));
T::ok(re_c14n_without($pap['xml'], [$NP]) === re_c14n_without(policy_base_config($fwP)['xml'], []), 'nothing else in the pfSense configuration changed (C14N)');
T::ok(re_plan($fwP, (int)$pa['deployment_id'], $pap['xml'])['change_count'] === 0, 'planning again on the result changes nothing (found by its tracker)');
T::ok($pt !== '1700000101' && $pt !== '1700000102' && rules_editor_new_tracker(rules_editor_root($FP)) !== '', 'the tracker is not one the configuration already uses');
re_backup($fwP, (string)$pap['xml']);   // the firewall now has the rule
$FP = platform_firewall($fwP);
$pe = rules_editor_plan($FP, re_req($FP, 'edit', 'legacy', "tracker:{$pt}", array_replace(re_fields($FP, 'legacy', "tracker:{$pt}"), ['destination_port' => '2323', 'description' => 'LAN no telnet (alt)'])));
$pep = re_plan($fwP, (int)$pe['deployment_id']);
T::ok($pe['ok'] && $pep['ok'] && re_x($pep['xml'], "{$NP}/destination/port") === '2323' && re_x($pep['xml'], "{$NP}/descr") === 'LAN no telnet (alt)'
      && re_x($pep['xml'], "{$NP}/tracker") === $pt, 'edit a pfSense rule by tracker: ' . $errs($pe));
$pg = rules_editor_plan($FP, re_req($FP, 'toggle', 'legacy', "tracker:{$pt}", ['enabled' => '']));
$pgp = re_plan($fwP, (int)$pg['deployment_id']);
T::ok($pg['ok'] && re_count($pgp['xml'], "{$NP}/disabled") === 1, 'disable a pfSense rule: <disabled> is set: ' . $errs($pg));
$pd = rules_editor_plan($FP, re_req($FP, 'delete', 'legacy', "tracker:{$pt}"));
$pdp = re_plan($fwP, (int)$pd['deployment_id']);
T::ok($pd['ok'] && re_count($pdp['xml'], $NP) === 0 && re_c14n_without($pdp['xml'], []) === re_c14n_without(file_get_contents(TEST_ROOT . '/tests/fixtures/rules/pfsense.xml'), []),
      'delete it again: the configuration is back to the original: ' . $errs($pd));
$pk = rules_editor_plan($FP, re_req($FP, 'delete', 'legacy', 'tracker:1700000102'));
T::ok($pk['ok'] && re_count(re_plan($fwP, (int)$pk['deployment_id'])['xml'], $PR('1700000102')) === 0, 'an existing pfSense rule can be deleted: ' . $errs($pk));
$tP = db()->query('SELECT status FROM policy_deployment_targets WHERE deployment_id = ' . (int)$pk['deployment_id'])->fetchColumn();
T::eq('blocked', $tP, 'outside the lab list a pfSense rule change is preview only, as on OPNsense');

// ---------------------------------------------------------------------------------------------------------------------
T::group('Refused at plan time');
$baseXml = policy_base_config($fw)['xml'];
$gone = re_doc($baseXml);
$n = (new DOMXPath($gone))->query($MR('4'))->item(0);
$n->parentNode->removeChild($n);
$pg = re_plan($fw, (int)$e['deployment_id'], $gone->saveXML());
T::ok(!$pg['ok'] && str_contains(implode(' ', $pg['errors']), 'is not in this firewall') && $pg['xml'] === null, 'an edited rule that is gone is refused; nothing is rendered');
$pc = re_plan($fw, (int)$e['deployment_id'], re_with($baseXml, $MR('4'), ['gateway' => 'OTHER_GW']));
T::ok(!$pc['ok'] && str_contains(implode(' ', $pc['errors']), 'changed on the firewall'), 'a rule whose other options changed after the edit is refused');
$pd = re_plan($fw, (int)$d['deployment_id'], re_with($baseXml, $MR('2'), ['destination_port' => '8443']));
T::ok(!$pd['ok'] && str_contains(implode(' ', $pd['errors']), 'changed on the firewall'), 'a delete of a rule that changed is refused');
$pu = re_plan($fw, (int)$r['deployment_id'], (string)re_with($baseXml, '/opnsense/OPNsense/Firewall/Alias/aliases/alias[name="WebServers"]', ['name' => 'Renamed']));
T::ok(!$pu['ok'] && str_contains(implode(' ', $pu['errors']), "'WebServers' is not any"), 'a new rule naming an alias that no longer exists is refused at plan time');
$fwOther = re_fw($XML);
$po = policy_plan($XML, policy_context(platform_firewall($fwOther), (int)$dep['revision_id'])['ctx']);
T::ok(!$po['ok'] && str_contains(implode(' ', $po['errors']), 'another firewall'), 'the revision cannot be planned on another firewall');

// ---------------------------------------------------------------------------------------------------------------------
T::group('Anti-lockout');
$lock = fn(array $req, ?array $FF = null) => rules_editor_validate($FF ?? $F, $req);
$dis = $lock(re_req($F, 'toggle', 'mvc', $M('1'), ['enabled' => '']));
T::ok(!$dis['ok'] && str_contains($errs($dis), 'would block the management path from the manager (198.51.100.5) to the firewall') && str_contains($errs($dis), 'via wan'),
      'disabling the rule that lets the manager in is refused: ' . substr($errs($dis), 0, 200));
T::ok(!$lock(re_req($F, 'delete', 'mvc', $M('1')))['ok'], 'deleting it is refused');
$blockSelf = ['op' => 'add', 'section' => 'mvc', 'rule_action' => 'block', 'enabled' => '1', 'interfaces' => ['wan'], 'direction' => 'in', 'ipprotocol' => 'inet',
              'protocol' => 'tcp', 'source' => 'any', 'destination' => '(self)', 'destination_port' => '8443', 'description' => 'No GUI from WAN'];
T::ok(!$lock($blockSelf + ['placement' => 'top'])['ok'] && str_contains($errs($lock($blockSelf + ['placement' => 'top'])), 'on TCP 8443'),
      "a block of the firewall's GUI port above the manager's allow rule is refused (configured web GUI port 8443)");
T::ok($lock($blockSelf + ['placement' => 'after:' . $M('1')])['ok'], 'the same block below the allow rule passes: ' . $errs($lock($blockSelf + ['placement' => 'after:' . $M('1')])));
T::ok(!$lock(re_req($F, 'move', 'mvc', $M('3'), ['placement' => 'top']))['ok'], 'moving "Block the rest" to the top of WAN is refused');
T::ok(!$lock(re_req($F, 'edit', 'mvc', $M('1'), array_replace(re_fields($F, 'mvc', $M('1')), ['source' => '203.0.113.0/24'])))['ok'],
      "narrowing the manager's allow rule to another network is refused");
$maybe = $lock(['source' => 'Blocklist', 'destination_port' => ''] + $blockSelf + ['placement' => 'top']);
T::ok(!$maybe['ok'] && str_contains($errs($maybe), 'might match'), 'a block whose source is a URL table (contents unknown) is refused as "might match"');
$out = $lock(['op' => 'add', 'section' => 'mvc', 'placement' => 'top', 'rule_action' => 'block', 'enabled' => '1', 'interfaces' => ['wan', 'lan'], 'quick' => '1',
              'direction' => 'out', 'ipprotocol' => 'inet', 'protocol' => 'tcp', 'source' => 'any', 'destination' => '198.51.100.0/24', 'destination_port' => '443',
              'description' => 'No HTTPS out']);
T::ok(!$out['ok'] && str_contains($errs($out), 'from the firewall to the manager (198.51.100.5) on TCP 443'), "a floating outbound block of the manager's HTTPS (agent check-in) is refused");
T::ok($lock(['destination' => '192.0.2.128/26'] + $blockSelf + ['placement' => 'top', 'destination_port' => '25'])['ok'], 'a block that cannot match the management path passes');
$lanBlock = re_req($F, 'edit', 'mvc', $M('4'), array_replace(re_fields($F, 'mvc', $M('4')), ['rule_action' => 'block']));
T::ok($lock($lanBlock)['ok'], "blocking on LAN passes while OPNsense's anti-lockout rule keeps the manager's LAN address in: " . $errs($lock($lanBlock)));
$fwN = re_fw(str_replace('<webgui>', '<webgui><noantilockout>1</noantilockout>', $XML));
$FN = platform_firewall($fwN);
$nb = $lock(re_req($FN, 'edit', 'mvc', $M('4'), array_replace(re_fields($FN, 'mvc', $M('4')), ['rule_action' => 'block'])), $FN);
T::ok(!$nb['ok'] && str_contains($errs($nb), 'from the manager (192.0.2.50)') && str_contains($errs($nb), 'via lan'),
      'with the anti-lockout rule switched off the same change is refused for the LAN manager address');
re_setting('policy_manager_source_ips', '');
T::ok(str_contains($errs($lock(re_req($F, 'toggle', 'mvc', $M('5'), ['enabled' => '1']))), 'source addresses are not configured'),
      "without the manager's addresses a change that alters what passes is refused");
T::ok($lock(re_req($F, 'edit', 'mvc', $M('5'), array_replace(re_fields($F, 'mvc', $M('5')), ['description' => 'Guests'])))['ok'],
      'a description-only edit still passes');
re_setting('policy_manager_source_ips', '198.51.100.5, 192.0.2.50');
// The planner enforces it, not only the form: a revision whose change became dangerous on a newer base is blocked.
$safe = rules_editor_plan($F, re_req($F, 'edit', 'mvc', $M('5'), array_replace(re_fields($F, 'mvc', $M('5')), ['description' => 'Guests (still off)'])));
$ctx = policy_context($F, (int)db()->query('SELECT revision_id FROM policy_deployments WHERE id = ' . (int)$safe['deployment_id'])->fetchColumn())['ctx'];
$ctx['content']['components'][0] = ['operation' => 'toggle', 'enabled' => false, 'rule_ref' => $M('1'), 'placement' => [],
    'fingerprint' => policy_rule_edit_fingerprint(policy_rule_edit_find(policy_dom_load($baseXml)->documentElement, 'mvc', $M('1'))['node'], 'mvc', 'toggle')]
    + $ctx['content']['components'][0];
$pl = policy_plan($baseXml, $ctx);
T::ok($safe['ok'] && $pl['ok'] && (bool)array_filter($pl['blockers'], fn($b) => str_contains($b, 'management path')), 'the planner itself blocks a lockout (not only the form)');

// ---------------------------------------------------------------------------------------------------------------------
T::group('Two-person approval and lab-only apply');
$depRow = policy_deployment_get((int)$r['deployment_id']);
re_setting('policy_two_person', 'high_impact');
$tp2 = policy_two_person_check($depRow, $content, 're-planner');
T::ok($tp2['required'] && !$tp2['allowed'] && str_contains($tp2['reason'], 'a change to firewall rules'), 'with two-person approval on high impact, the planner may not approve a rule change');
re_setting('policy_two_person', 'off');
T::ok($targets[0]['status'] === 'blocked', 'outside policy_apply_lab_firewall_ids the target is blocked (preview only)');
$pv = policy_preview_firewall($F, (int)$dep['revision_id']);
T::ok($pv['preview_only'] && !$pv['approvable'] && (bool)array_filter($pv['blockers'], fn($b) => str_starts_with($b, 'Preview only:')), 'the preview says why: not a lab firewall');
T::ok(!policy_deployment_approve((int)$r['deployment_id'])['ok'] && !policy_deployment_execute((int)$r['deployment_id'])['ok'], 'it can be neither approved nor started');
$applied = fn(int $f) => (int)db()->query("SELECT COUNT(*) FROM firewall_commands WHERE firewall_id = {$f} AND (action LIKE 'policy%' OR command LIKE '%OPNMGR_POLICY%')")->fetchColumn();
T::ok($applied($fw) === 0, 'nothing was queued for the firewall');
$fwOld = re_fw($XML, 'opnsense', null, '1.9.0');
re_setting('policy_apply_lab_firewall_ids', (string)$fwOld);
$FO = platform_firewall($fwOld);
$ro = rules_editor_plan($FO, re_req($FO, 'toggle', 'mvc', $M('5'), ['enabled' => '1']));
$pvO = policy_preview_firewall($FO, (int)db()->query('SELECT revision_id FROM policy_deployments WHERE id = ' . (int)$ro['deployment_id'])->fetchColumn());
T::ok($ro['ok'] && $pvO['preview_only'] && (bool)array_filter($pvO['blockers'], fn($b) => str_contains($b, 'recovery timer')) && $applied($fwOld) === 0,
      'a lab firewall whose agent would kill the recovery timer stays preview only');
$fwLab = re_fw($XML);
re_setting('policy_apply_lab_firewall_ids', (string)$fwLab);
$FL = platform_firewall($fwLab);
$rl = rules_editor_plan($FL, re_req($FL, 'toggle', 'mvc', $M('5'), ['enabled' => '1']));
$tl = db()->query('SELECT status, approvable FROM policy_deployment_targets WHERE deployment_id = ' . (int)$rl['deployment_id'])->fetch(PDO::FETCH_ASSOC);
T::ok($rl['ok'] && $tl['status'] === 'planned' && (int)$tl['approvable'] === 1 && $applied($fwLab) === 0,
      'on a lab firewall with a current agent the same change is approvable, and still nothing is queued before approval: ' . json_encode($tl));
re_setting('policy_apply_lab_firewall_ids', '');

// ---------------------------------------------------------------------------------------------------------------------
T::group('Pages: permission, CSRF, scope, preview, audit');
$mkCustomer = function (string $name) use (&$CUST): int {
    db()->prepare('INSERT INTO customers (name) VALUES (?)')->execute([$name . getmypid()]);
    return $CUST[] = (int)db()->lastInsertId();
};
$cA = $mkCustomer('__re_a_');
$cB = $mkCustomer('__re_b_');
$fwA = re_fw(str_replace('>Web servers<', '>Web servers &lt;script&gt;alert(1)&lt;/script&gt;<', $XML), 'opnsense', $cA);
$fwBc = re_fw($XML, 'opnsense', $cB);
$U = [];
foreach (['admin', 'technician', 'readonly'] as $role) {
    db()->prepare('INSERT INTO users (username, password, role, is_active, totp_secret) VALUES (?, "x", ?, 1, "JBSWY3DPEHPK3PXP")')->execute(['__re_' . $role . bin2hex(random_bytes(3)), $role]);
    $uid = (int)db()->lastInsertId();
    $U[$role] = ['user_id' => $uid, 'username' => 'u' . $uid, 'role' => $role, 'session_version' => 0, 'twofa_verified' => true,
                 'login_time' => time(), 'last_activity' => time(), 'last_regenerated' => time(), 'csrf_token' => str_repeat('k', 64)];
}
db()->prepare('INSERT INTO user_customer_scopes (user_id, customer_id) VALUES (?, ?)')->execute([$U['technician']['user_id'], $cA]);
register_shutdown_function(function () use ($U) {
    foreach ($U as $uu) {
        foreach (['user_customer_scopes', 'audit_log'] as $t) { db()->prepare("DELETE FROM {$t} WHERE user_id = ?")->execute([$uu['user_id']]); }
        db()->prepare('DELETE FROM users WHERE id = ?')->execute([$uu['user_id']]);
    }
});
$count = fn() => (int)db()->query('SELECT COUNT(*) FROM policy_deployments')->fetchColumn();
$FA = platform_firewall($fwA);
$fpA = rules_editor_rule(rules_editor_root($FA), 'mvc', $M('2'))['fingerprint'];
$post = ['csrf' => str_repeat('k', 64), 'id' => $fwA, 'op' => 'edit', 'section' => 'mvc', 'ref' => $M('2'), 'fingerprint' => $fpA]
      + array_replace(re_fields($FA, 'mvc', $M('2')), ['destination_port' => '443']);

$list = call_endpoint('rules.php', ['method' => 'GET', 'session' => $U['admin'], 'get' => ['id' => $fwA]]);
T::ok(str_contains($list['body'], '/rules_edit.php?id=' . $fwA . '&amp;op=edit&amp;section=mvc&amp;ref=' . $M('2')) && str_contains($list['body'], 'op=add')
      && str_contains($list['body'], 'section=legacy&amp;ref=tracker%3A1700000001') && str_contains($list['body'], '>template<'),
      'the rule viewer links every rule to the editor (legacy rules by tracker); template rules are marked, not linked');
$roList = call_endpoint('rules.php', ['method' => 'GET', 'session' => $U['readonly'], 'get' => ['id' => $fwA]]);
T::ok($roList['status'] === 200 && !str_contains($roList['body'], '/rules_edit.php'), 'read-only users see the rules without editor links');
$pfList = call_endpoint('rules.php', ['method' => 'GET', 'session' => $U['admin'], 'get' => ['id' => $fwP]]);
T::ok(str_contains($pfList['body'], 'op=edit&amp;section=legacy&amp;ref=tracker%3A1700000101') && !str_contains($pfList['body'], 'not supported on pfSense'),
      'pfSense (3.140.0): every rule links to the editor by its tracker');
$pfEdit = call_endpoint('rules_edit.php', ['method' => 'GET', 'session' => $U['admin'], 'get' => ['id' => $fwP, 'op' => 'add']]);
T::ok($pfEdit['status'] === 200 && str_contains($pfEdit['body'], 'name="rule_action"') && str_contains($pfEdit['body'], 'Branch LAN')
      && !str_contains($pfEdit['body'], 'OPNsense firewalls only'), "the editor shows a pfSense user the form, with the firewall's own interfaces");
$form = call_endpoint('rules_edit.php', ['method' => 'GET', 'session' => $U['admin'], 'get' => ['id' => $fwA, 'op' => 'edit', 'section' => 'mvc', 'ref' => $M('2')]]);
T::ok($form['status'] === 200 && str_contains($form['body'], 'name="destination_port"') && str_contains($form['body'], 'value="WebPorts"')
      && str_contains($form['body'], 'name="fingerprint" value="' . $fpA . '"') && !str_contains($form['body'], '<script>alert(1)</script>')
      && str_contains($form['body'], '&lt;script&gt;'), 'the edit form is filled from the newest backup and escapes the description');
$n0 = $count();
foreach (['GET' => ['method' => 'GET', 'get' => ['id' => $fwA, 'op' => 'add']], 'POST' => ['post' => ['action' => 'plan'] + $post]] as $m => $o) {
    $res = call_endpoint('rules_edit.php', ['session' => $U['readonly']] + $o);
    T::ok(in_array($res['status'], [302, 403], true) && $count() === $n0, "read-only users are refused ({$m}), nothing is planned");
}
$bad = call_endpoint('rules_edit.php', ['session' => $U['admin'], 'post' => ['action' => 'plan', 'csrf' => 'wrong'] + $post]);
T::ok($count() === $n0 && str_contains($bad['body'], 'CSRF'), 'a request without the CSRF token plans nothing');
$sc = call_endpoint('rules_edit.php', ['session' => $U['technician'], 'post' => ['action' => 'plan', 'id' => $fwBc] + $post]);
$scg = call_endpoint('rules_edit.php', ['method' => 'GET', 'session' => $U['technician'], 'get' => ['id' => $fwBc, 'op' => 'add']]);
T::ok($sc['status'] === 404 && $scg['status'] === 404 && $count() === $n0 && !str_contains($scg['body'], 'name="action"'),
      "a technician scoped to customer A gets 404 for customer B's firewall and plans nothing");
$pre = call_endpoint('rules_edit.php', ['session' => $U['technician'], 'post' => ['action' => 'preview'] + $post]);
T::ok($pre['status'] === 200 && $count() === $n0 && str_contains($pre['body'], 'Preview: what would change') && str_contains($pre['body'], 'WebPorts')
      && str_contains($pre['body'], 'WebServers port 443') && !str_contains($pre['body'], '<script>alert(1)</script>'), 'a technician in scope previews before and after; nothing is saved; output escaped');
$lockPost = ['csrf' => str_repeat('k', 64), 'id' => $fwA, 'op' => 'toggle', 'section' => 'mvc', 'ref' => $M('1'), 'enabled' => '',
             'fingerprint' => rules_editor_rule(rules_editor_root($FA), 'mvc', $M('1'))['fingerprint']];
$lk = call_endpoint('rules_edit.php', ['session' => $U['admin'], 'post' => ['action' => 'plan'] + $lockPost]);
T::ok($count() === $n0 && str_contains($lk['body'], 'management path'), 'the page refuses a lockout and plans nothing');
$pl2 = call_endpoint('rules_edit.php', ['session' => $U['technician'], 'post' => ['action' => 'plan'] + $post]);
T::ok($count() === $n0 + 1 && str_contains($pl2['body'], 'Review the plan') && str_contains($pl2['body'], '/policy_deploy.php?id='), 'a technician plans it and is sent to the plan');
$au = db()->prepare("SELECT COUNT(*) FROM audit_log WHERE action = 'policy.rules_edit' AND object_id = ? AND user_id = ? AND success = 1");
$au->execute([(string)$fwA, $U['technician']['user_id']]);
$auf = db()->prepare("SELECT COUNT(*) FROM audit_log WHERE action = 'policy.rules_edit' AND object_id = ? AND success = 0");
$auf->execute([(string)$fwA]);
T::ok((int)$au->fetchColumn() === 1 && (int)$auf->fetchColumn() >= 1, 'planned and refused changes are both in the audit log');
$dpg = call_endpoint('policy_deploy.php', ['method' => 'GET', 'session' => $U['admin'], 'get' => ['id' => (int)db()->query('SELECT MAX(id) FROM policy_deployments')->fetchColumn()]]);
T::ok($dpg['status'] === 200 && str_contains($dpg['body'], 'filter_rule') && str_contains($dpg['body'], 'WebPorts'), 'the deployment page shows the planned rule change');

exit(T::summary());
