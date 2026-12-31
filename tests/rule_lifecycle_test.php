<?php
/**
 * Rule lifecycle (Phase 2 item 10, docs/RULE_LIFECYCLE.md) against a disposable database and the synthetic OPNsense
 * configuration tests/fixtures/rules/opnsense-edit.xml (documentation addresses only). No firewall is contacted: the
 * agent is simulated by completing queued commands and uploading backups the way the agent endpoints would.
 *
 * Proves:
 *  - rule identity is the native uuid / pfSense tracker, never the position; NAT rules are covered;
 *  - metadata create / update / archive with customer scope (another customer's firewall is "not found"), owner and
 *    reviewer must be staff who can see the firewall, a ClientSt0r ticket link must belong to the same customer;
 *  - pages: read-only users read but cannot write (403), CSRF, scope 404, the rule viewer's ownership panel;
 *  - observed configuration revisions: changed, missing, back;
 *  - recertification: one reminder per review (not repeated each run), alert policy mutes honoured, escalation once
 *    after the due date, delegated review (only the delegate or an administrator decides), expiry needs a renewal date;
 *  - a "remove" decision only PLANS a rule editor deployment: nothing approved, nothing queued for the firewall;
 *  - temporary access: explicit timezone, DST gap and repeated hour refused, elapsed-time duration across a DST change;
 *    activation and reversion planned and bound together; the generic pages cannot approve, start or schedule it;
 *    approval reuses policy_deployment_approve (two-person rules); a paused instance does not dispatch; activation at
 *    the start, post-check; expiry with the firewall offline -> unresolved + escalated once, nothing revoked or extended;
 *    back online -> pre-approved reversion, revoked only after a later configuration read; expiry after another rule
 *    changed -> unresolved, the removal only planned for review; a tampered expiry is never acted on;
 *  - evidence export: scoped, redacted, CSV formula-safe.
 *
 *   tests/lib/make_test_db.sh opnsense_fw_test_wl && DB_NAME=opnsense_fw_test_wl php tests/rule_lifecycle_test.php
 */

require_once __DIR__ . '/bootstrap.php';
require_once TEST_ROOT . '/inc/bootstrap_agent.php';
require_once TEST_ROOT . '/inc/auth.php';
require_once TEST_ROOT . '/inc/permissions.php';
require_once TEST_ROOT . '/inc/rule_lifecycle.php';
require_once TEST_ROOT . '/inc/rule_access.php';

if (strpos((string)db()->query('SELECT DATABASE()')->fetchColumn(), 'opnsense_fw_test') !== 0) {
    fwrite(STDERR, "Refusing: not connected to a test database\n");
    exit(2);
}
if (!function_exists('integration_emit')) {
    function integration_emit(string $event, array $ctx): ?string { return null; }
}

$TMP = sys_get_temp_dir() . '/opnmgr-rl-' . getmypid();
@mkdir($TMP, 0700, true);
$FWS = [];
$CUST = [];
$USERS = [];
$SETTINGS = ['policy_apply_lab_firewall_ids', 'policy_manager_source_ips', 'policy_max_backup_age_minutes', 'policy_two_person', 'instance_paused',
             'rule_recert_reminder_days', 'rule_recert_escalate_days'];
$in = implode(',', array_fill(0, count($SETTINGS), '?'));
$sq = db()->prepare("SELECT name, value FROM settings WHERE name IN ({$in})");
$sq->execute($SETTINGS);
$savedSettings = $sq->fetchAll(PDO::FETCH_KEY_PAIR);
register_shutdown_function(function () use (&$FWS, &$CUST, &$USERS, $TMP, $savedSettings, $SETTINGS) {
    foreach ($FWS as $id) {
        $tq = db()->prepare("SELECT id FROM policy_templates WHERE name = ? OR name LIKE ?");
        $tq->execute(['Firewall rule edits: firewall #' . $id, 'Temporary access #%: firewall #' . $id]);
        foreach ($tq->fetchAll(PDO::FETCH_COLUMN) as $t) {
            foreach (['policy_deployments', 'policy_template_revisions'] as $tb) { db()->prepare("DELETE FROM {$tb} WHERE template_id = ?")->execute([$t]); }
            db()->prepare('DELETE FROM policy_templates WHERE id = ?')->execute([$t]);
        }
        foreach (['firewall_commands', 'backups', 'audit_log', 'policy_deployment_targets', 'policy_firewall_locks', 'policy_firewall_state',
                  'rule_metadata', 'rule_metadata_history', 'rule_reviews', 'rule_access_grants', 'alert_incidents', 'integration_ticket_links'] as $t) {
            db()->prepare("DELETE FROM {$t} WHERE firewall_id = ?")->execute([$id]);
        }
        db()->prepare('DELETE FROM alert_policies WHERE firewall_id = ?')->execute([$id]);
        db()->prepare('DELETE FROM firewalls WHERE id = ?')->execute([$id]);
    }
    foreach ($USERS as $u) {
        foreach (['user_customer_scopes', 'audit_log'] as $t) { db()->prepare("DELETE FROM {$t} WHERE user_id = ?")->execute([$u]); }
        db()->prepare('DELETE FROM users WHERE id = ?')->execute([$u]);
    }
    foreach ($CUST as $c) { db()->prepare('DELETE FROM customers WHERE id = ?')->execute([$c]); }
    $in = implode(',', array_fill(0, count($SETTINGS), '?'));
    db()->prepare("DELETE FROM settings WHERE name IN ({$in})")->execute($SETTINGS);
    foreach ($savedSettings as $k => $v) { db()->prepare('INSERT INTO settings (name, value) VALUES (?,?)')->execute([$k, $v]); }
    exec('rm -rf ' . escapeshellarg($TMP));
});

function rl_setting(string $k, ?string $v): void {
    if ($v === null) {
        db()->prepare('DELETE FROM settings WHERE name = ?')->execute([$k]);
        return;
    }
    db()->prepare('INSERT INTO settings (name, value) VALUES (?,?) ON DUPLICATE KEY UPDATE value = VALUES(value)')->execute([$k, $v]);
}
/** A validated backup as the agent upload stores it; $at overrides the backup time. */
function rl_backup(int $fw, string $xml, ?int $at = null): int {
    global $TMP;
    $path = "{$TMP}/fw{$fw}-" . bin2hex(random_bytes(4)) . '.xml';
    file_put_contents($path, $xml);
    $t = date('Y-m-d H:i:s', $at ?? time());
    db()->prepare('INSERT INTO backups (firewall_id, backup_file, description, backup_type, file_size, storage_path, checksum_sha256, validated, uploaded_at, created_at)
                   VALUES (?,?,?,"automated",?,?,?,1,?,?)')->execute([$fw, basename($path), 'test', strlen($xml), $path, hash('sha256', $xml), $t, $t]);
    return (int)db()->lastInsertId();
}
function rl_fulfil(int $backupId, string $xml): void {
    global $TMP;
    $path = "{$TMP}/upload-{$backupId}.xml";
    file_put_contents($path, $xml);
    db()->prepare('UPDATE backups SET storage_path = ?, checksum_sha256 = ?, file_size = ?, validated = 1, uploaded_at = NOW() WHERE id = ?')
        ->execute([$path, hash('sha256', $xml), strlen($xml), $backupId]);
}
function rl_fw(string $xml, ?int $customer): int {
    global $FWS;
    $cols = ['hostname' => 'rl-' . bin2hex(random_bytes(3)) . '.example', 'ip_address' => '203.0.113.30', 'wan_ip' => '203.0.113.30', 'hardware_id' => bin2hex(random_bytes(16)),
             'status' => 'online', 'update_ring' => 'production', 'platform_family' => 'opnsense', 'platform_os_version' => '26.7.8', 'platform_detection_confidence' => 'high',
             'platform_verified_at' => date('Y-m-d H:i:s'), 'platform_probe' => json_encode(['opnsense_config_api' => true]),
             'last_checkin' => date('Y-m-d H:i:s', time() - 60), 'customer_id' => $customer, 'agent_version' => '1.9.3'];
    db()->prepare('INSERT INTO firewalls (' . implode(',', array_keys($cols)) . ') VALUES (' . implode(',', array_fill(0, count($cols), '?')) . ')')->execute(array_values($cols));
    $id = $FWS[] = (int)db()->lastInsertId();
    rl_backup($id, $xml, time() - 120);
    return $id;
}
function rl_user(string $role, ?int $customer = null): array {
    global $USERS;
    db()->prepare('INSERT INTO users (username, password, role, is_active, totp_secret) VALUES (?, "x", ?, 1, "JBSWY3DPEHPK3PXP")')->execute(['__rl_' . $role . bin2hex(random_bytes(3)), $role]);
    $uid = $USERS[] = (int)db()->lastInsertId();
    if ($customer) { db()->prepare('INSERT INTO user_customer_scopes (user_id, customer_id) VALUES (?, ?)')->execute([$uid, $customer]); }
    $name = (string)db()->query("SELECT username FROM users WHERE id = {$uid}")->fetchColumn();
    return ['user_id' => $uid, 'username' => $name, 'role' => $role, 'session_version' => 0, 'twofa_verified' => true,
            'login_time' => time(), 'last_activity' => time(), 'last_regenerated' => time(), 'csrf_token' => str_repeat('k', 64)];
}
function rl_as(array $u): void {
    $_SESSION = $u;
    scope_cache_forget();
}
function rl_target(int $depId): array {
    return db()->query('SELECT * FROM policy_deployment_targets WHERE deployment_id = ' . $depId)->fetch(PDO::FETCH_ASSOC) ?: [];
}
function rl_complete(?int $cmdId, string $result): void {
    db()->prepare('UPDATE firewall_commands SET status = "completed", result = ?, completed_at = NOW() WHERE id = ?')->execute([$result, $cmdId]);
}
function rl_checkin(int $fw): void {
    db()->prepare('UPDATE firewalls SET last_checkin = DATE_ADD(NOW(), INTERVAL 5 SECOND), status = "online" WHERE id = ?')->execute([$fw]);
}
/** What the device holds after a deployment's plan is applied to the current base. */
function rl_artifact(int $fw, int $depId): string {
    $d = policy_deployment_get($depId);
    $c = policy_context(platform_firewall($fw), (int)$d['revision_id'], (string)$d['mode']);
    return (string)policy_plan(policy_base_config($fw)['xml'], $c['ctx'])['xml'];
}
/** Drive a dispatched deployment through apply -> read-back -> confirm like the agent would. @return string the read-back XML */
function rl_succeed(int $fw, int $depId): string {
    $art = rl_artifact($fw, $depId);
    $t = rl_target($depId);
    rl_complete((int)$t['apply_command_id'], "fetched\nOPNMGR_POLICY_APPLY=ok deadline=123");
    policy_reconcile();
    $t = rl_target($depId);
    rl_fulfil((int)$t['verify_backup_id'], $art);
    rl_checkin($fw);
    policy_reconcile();
    $t = rl_target($depId);
    rl_complete((int)$t['confirm_command_id'], 'OPNMGR_POLICY_CONFIRM=ok');
    policy_reconcile();
    return $art;
}
function rl_count(string $sql, array $p = []): int {
    $q = db()->prepare($sql);
    $q->execute($p);
    return (int)$q->fetchColumn();
}
function rl_grant(int $id): array {
    return rla_row($id) ?? [];
}
$applies = fn(int $fw) => rl_count("SELECT COUNT(*) FROM firewall_commands WHERE firewall_id = ? AND action = 'policy_apply'", [$fw]);

rl_setting('policy_manager_source_ips', '198.51.100.5, 192.0.2.50');
rl_setting('policy_max_backup_age_minutes', '60');
rl_setting('policy_two_person', 'off');
rl_setting('instance_paused', null);
rl_setting('rule_recert_reminder_days', '14');
rl_setting('rule_recert_escalate_days', '7');

$NAT = '<nat><rule uuid="7a7a7a7a-1111-4222-8333-000000000f01"><interface>wan</interface><protocol>tcp</protocol><source><any/></source>'
     . '<destination><network>wanip</network><port>8443</port></destination><target>192.0.2.80</target><local-port>443</local-port><descr>Web forward</descr></rule></nat>';
$XML = str_replace('</opnsense>', $NAT . "\n</opnsense>", (string)file_get_contents(TEST_ROOT . '/tests/fixtures/rules/opnsense-edit.xml'));
$M = fn(string $n) => '2f8b1d44-6b40-4c1f-8b3d-0000000000c' . $n;
$PF = '7a7a7a7a-1111-4222-8333-000000000f01';

foreach (['A', 'B'] as $c) {
    db()->prepare('INSERT INTO customers (name) VALUES (?)')->execute(['__rl_' . $c . getmypid()]);
    $CUST[$c] = (int)db()->lastInsertId();
}
$fwA = rl_fw($XML, $CUST['A']);
$fwB = rl_fw($XML, $CUST['B']);
$U = ['admin' => rl_user('admin'), 'admin2' => rl_user('admin'), 'techA' => rl_user('technician', $CUST['A']), 'techB' => rl_user('technician', $CUST['B']),
      'tech' => rl_user('technician'), 'ro' => rl_user('readonly')];
$base = ['owner_user_id' => $U['techA']['user_id'], 'justification' => 'Web servers reach the internet for updates', 'customer_authorization' => 'Jane at the customer, e-mail 2026-12-01',
         'review_interval_days' => '90', 'notify' => '1'];

// ---------------------------------------------------------------------------------------------------------------------
T::group('Identity: native uuid / tracker, filter and NAT');
$inv = rlc_load_inventory($fwA);
T::ok($inv['ok'] && isset($inv['inventory']['filter|' . $M('2')]) && isset($inv['inventory']['filter|tracker:1700000001']) && isset($inv['inventory']['port_forward|' . $PF]),
      'MVC rules by uuid, legacy rules by tracker, port forwards by uuid');
T::ok(!array_filter(array_keys($inv['inventory']), fn($k) => preg_match('/\|\d+$/', $k)), 'no rule is keyed by its position');
T::ok(rlc_ref('1700000001') === 'tracker:1700000001' && rlc_valid_ref($M('1')) && !rlc_valid_ref('3') && !rlc_valid_ref('tracker:x'), 'reference format');

// ---------------------------------------------------------------------------------------------------------------------
T::group('Metadata: create, update, scope, owner and ticket checks');
rl_as($U['techA']);
$r = rlc_meta_save($fwA, 'filter', $M('2'), $base + ['ticket_ref' => 'CS-1042', 'ticket_url' => 'https://tickets.example/t/1042']);
T::ok($r['ok'], 'a technician records an owner and justification for a rule of their customer: ' . implode('; ', $r['errors']));
$meta = rlc_meta_get($r['id']);
T::ok($meta && $meta['rule_label'] === 'Web servers' && $meta['owner_user_id'] == $U['techA']['user_id'] && $meta['review_due_on'] === date('Y-m-d', strtotime('+90 days')),
      'stored with the observed label and a review date one interval ahead');
T::ok(!rlc_meta_save($fwB, 'filter', $M('2'), $base)['ok'] && rlc_meta_save($fwB, 'filter', $M('2'), $base)['errors'] === ['Firewall not found'],
      "another customer's firewall answers not found");
T::ok(!rlc_meta_save($fwA, 'filter', '2f8b1d44-6b40-4c1f-8b3d-0000000000ff', $base)['ok'], 'a rule that is not in the newest backup cannot get a record');
$bad = rlc_meta_save($fwA, 'filter', $M('3'), ['owner_user_id' => $U['techB']['user_id']] + $base);
T::ok(!$bad['ok'] && str_contains(implode(' ', $bad['errors']), 'cannot see this firewall'), "an owner outside the firewall's customer scope is refused");
db()->prepare("INSERT INTO integration_ticket_links (destination_id, incident_id, link_state, external_id, external_url, customer_id, firewall_id) VALUES (1, 1, 'active', 'T-77', 'https://cs.example/t/77', ?, ?)")
    ->execute([$CUST['B'], $fwB]);
$tB = (int)db()->lastInsertId();
db()->prepare("INSERT INTO integration_ticket_links (destination_id, incident_id, link_state, external_id, external_url, customer_id, firewall_id) VALUES (1, 2, 'active', 'T-78', 'https://cs.example/t/78', ?, ?)")
    ->execute([$CUST['A'], $fwA]);
$tA = (int)db()->lastInsertId();
T::ok(!rlc_meta_save($fwA, 'filter', $M('3'), ['ticket_link_id' => $tB] + $base)['ok'], "another customer's ClientSt0r ticket cannot be referenced");
$r3 = rlc_meta_save($fwA, 'filter', $M('3'), ['ticket_link_id' => $tA] + $base);
$m3 = rlc_meta_get($r3['id']);
T::ok($r3['ok'] && $m3['ticket_ref'] === 'T-78' && (int)$m3['ticket_link_id'] === $tA, 'a ClientSt0r ticket of the same customer is linked (reference only)');
T::ok(!rlc_meta_save($fwA, 'filter', $M('3'), ['ticket_url' => 'javascript:alert(1)'] + $base)['ok'], 'a ticket link must be https');
$up = rlc_meta_save($fwA, 'filter', $M('2'), ['justification' => 'Updated justification'] + $base);
T::ok($up['ok'] && $up['id'] === $r['id'] && rl_count("SELECT COUNT(*) FROM rule_metadata_history WHERE metadata_id = ? AND event = 'updated' AND detail LIKE '%justification%'", [$r['id']]) === 1,
      'an update keeps the record and writes which fields changed to its history');
$rNat = rlc_meta_save($fwA, 'port_forward', $PF, $base);
T::ok($rNat['ok'], 'a NAT rule (port forward) carries a record too');
rl_as($U['techB']);
T::ok(rlc_meta_get($r['id']) === null && !array_filter(rlc_register(), fn($m) => (int)$m['firewall_id'] === $fwA),
      "a technician of customer B neither reads nor lists customer A's records");
rl_as($U['admin']);
T::ok(count(rlc_register(['firewall_id' => $fwA])) === 3, 'the register lists the three records for an administrator');

// ---------------------------------------------------------------------------------------------------------------------
T::group('Pages: read-only, CSRF, scope, rule viewer panel');
$post = ['csrf' => str_repeat('k', 64), 'action' => 'save_meta', 'id' => $fwA, 'kind' => 'filter', 'ref' => $M('4')] + $base;
$n0 = rl_count('SELECT COUNT(*) FROM rule_metadata');
$ro = call_endpoint('rule_lifecycle.php', ['session' => $U['ro'], 'post' => $post]);
T::ok(in_array($ro['status'], [302, 403], true) && rl_count('SELECT COUNT(*) FROM rule_metadata') === $n0, 'read-only users cannot write a record (refused, nothing stored)');
$roGet = call_endpoint('rule_lifecycle.php', ['method' => 'GET', 'session' => $U['ro'], 'get' => ['view' => 'rule', 'id' => $fwA, 'kind' => 'filter', 'ref' => $M('2')]]);
T::ok($roGet['status'] === 200 && str_contains($roGet['body'], 'Updated justification') && !str_contains($roGet['body'], 'name="justification"'),
      'read-only users read the record without a form');
$csrf = call_endpoint('rule_lifecycle.php', ['session' => $U['techA'], 'post' => ['csrf' => 'wrong'] + $post]);
T::ok(str_contains($csrf['body'], 'CSRF') && rl_count('SELECT COUNT(*) FROM rule_metadata') === $n0, 'a wrong CSRF token stores nothing');
$sc = call_endpoint('rule_lifecycle.php', ['method' => 'GET', 'session' => $U['techA'], 'get' => ['view' => 'rule', 'id' => $fwB, 'kind' => 'filter', 'ref' => $M('2')]]);
$scp = call_endpoint('rule_lifecycle.php', ['session' => $U['techA'], 'post' => ['id' => $fwB] + $post]);
T::ok($sc['status'] === 404 && $scp['status'] === 404 && rl_count('SELECT COUNT(*) FROM rule_metadata') === $n0, "customer B's firewall is 404 for a technician of customer A");
$ok = call_endpoint('rule_lifecycle.php', ['session' => $U['techA'], 'post' => $post]);
T::ok($ok['status'] === 200 && str_contains($ok['body'], 'Rule record saved') && rl_count('SELECT COUNT(*) FROM rule_metadata') === $n0 + 1, 'a technician in scope records a rule on the page');
$rv = call_endpoint('rules.php', ['method' => 'GET', 'session' => $U['admin'], 'get' => ['id' => $fwA]]);
T::ok($rv['status'] === 200 && str_contains($rv['body'], '>Ownership</th>') && str_contains($rv['body'], 'Record and history') && str_contains($rv['body'], 'Last use: No evidence')
      && str_contains($rv['body'], 'kind=port_forward'), 'the rule viewer shows an ownership panel per filter and NAT rule, with last use "No evidence"');
// Rule usage counters (inc/rule_usage.php) feed the last observed use, by the rule's own identity and firewall only.
db()->prepare("INSERT INTO rule_usage_intervals (firewall_id, rule_key, period_start, period_end, packets, evidence, first_hit_at, last_hit_at)
               VALUES (?, ?, '2026-01-01 10:00:00', '2026-01-01 12:00:00', 7, 'exact', '2026-01-01 11:00:00', '2026-01-01 11:30:00'),
                      (?, ?, '2026-01-02 10:00:00', '2026-01-02 12:00:00', 0, 'exact', NULL, NULL)")
    ->execute([$fwA, rule_usage_key(['native_id' => $M('2')]), $fwA, rule_usage_key(['native_id' => $M('2')])]);
$lu = rlc_last_use($fwA, 'filter', $M('2'));
T::ok($lu['evidence'] && $lu['at'] === '2026-01-01 11:30:00' && $lu['source'] === 'pf_counters', 'last observed use is the newest counter increase; a later interval without hits does not move it');
T::ok(!rlc_last_use($fwA, 'filter', $M('4'))['evidence'] && !rlc_last_use($fwB, 'filter', $M('2'))['evidence'] && !rlc_last_use($fwA, 'port_forward', $M('2'))['evidence'],
      'another rule, another firewall and a NAT rule stay "No evidence"');
db()->prepare("INSERT INTO rule_usage_intervals (firewall_id, rule_key, period_start, period_end, packets, evidence, last_hit_at)
               VALUES (?, 'tracker:9001', '2026-01-01 10:00:00', '2026-01-01 12:00:00', 7, 'exact', '2026-01-01 11:45:00')")->execute([$fwB]);
T::ok(rlc_last_use($fwB, 'filter', 'tracker:9001')['at'] === '2026-01-01 11:45:00', 'a pfSense style tracker reference finds its counters');
foreach (['register', 'queue', 'access'] as $v) {
    $pg = call_endpoint('rule_lifecycle.php', ['method' => 'GET', 'session' => $U['ro'], 'get' => ['view' => $v]]);
    T::ok($pg['status'] === 200 && str_contains($pg['body'], 'Rule lifecycle'), "the {$v} view renders for a read-only user");
}

// ---------------------------------------------------------------------------------------------------------------------
T::group('Observed configuration revisions');
$changed = str_replace('<description>Web servers</description>', '<description>Web servers (edited on the firewall)</description>', $XML);
rl_backup($fwA, $changed, time() - 60);
$o = rlc_observe_firewall($fwA);
T::ok($o['changed'] === 1 && rl_count("SELECT COUNT(*) FROM rule_metadata_history WHERE metadata_id = ? AND event = 'observed_change' AND source = 'config_revision'", [$r['id']]) === 1,
      'a rule changed in a newer backup is written to its history');
T::eq(['changed' => 0, 'missing' => 0, 'back' => 0], rlc_observe_firewall($fwA), 'the same backup is not observed twice');
$gone = preg_replace('~<rule uuid="2f8b1d44-6b40-4c1f-8b3d-0000000000c2">.*?</rule>~s', '', $changed);
rl_backup($fwA, $gone, time() - 50);
T::ok(rlc_observe_firewall($fwA)['missing'] === 1 && rlc_meta_get($r['id'])['status'] === 'missing', 'a rule gone from the newest backup is marked missing');
rl_backup($fwA, $changed, time() - 40);
T::ok(rlc_observe_firewall($fwA)['back'] === 1 && rlc_meta_get($r['id'])['status'] === 'active', 'and back when it reappears');
T::ok(count(rlc_deployment_history($fwA, $M('2'))) === 0, 'planner history is read from rule editor deployments (none yet)');

// ---------------------------------------------------------------------------------------------------------------------
T::group('OPNsense: one rule in both sections under the same uuid');
// As an upgrade leaves it: rule 2 is in the current rules and, with another description, in the old <filter> section.
$oldCopy = '<rule uuid="' . $M('2') . '"><type>pass</type><interface>lan</interface><ipprotocol>inet</ipprotocol><source><any/></source><destination><any/></destination><descr>Web servers, old copy</descr></rule>';
$BOTH = str_replace("</filter>", $oldCopy . '</filter>', $XML);
$CUR = '~<rule uuid="2f8b1d44-6b40-4c1f-8b3d-0000000000c2">(?:(?!</rule>).)*<description>.*?</rule>~s';
$fwD = rl_fw($BOTH, $CUST['A']);
$di = rlc_load_inventory($fwD)['inventory'];
T::ok(rlc_in_both_sections($di, 'filter', $M('2')) && !rlc_in_both_sections($di, 'filter', $M('3')) && count($di) === count($inv['inventory']) + 1
      && rlc_inventory_rule($di, 'filter', $M('2'))['label'] === 'Web servers' && rlc_inventory_rule($di, 'filter', $M('2'), 'legacy')['label'] === 'Web servers, old copy',
      'both copies are in the inventory; without a section, the current one is meant');
$dm = rlc_meta_save($fwD, 'filter', $M('2'), $base);
$dl = rlc_meta_save($fwD, 'filter', $M('2'), ['justification' => 'Left by the upgrade'] + $base, 'legacy');
T::ok($dm['ok'] && $dl['ok'] && $dm['id'] !== $dl['id'] && rlc_meta_get($dm['id'])['rule_label'] === 'Web servers' && rlc_meta_get($dl['id'])['rule_label'] === 'Web servers, old copy',
      'each copy has its own record, describing that copy');
T::ok(rlc_meta_save($fwD, 'filter', $M('2'), $base)['id'] === $dm['id'] && rlc_meta_get($dl['id'])['justification'] === 'Left by the upgrade', 'saving one leaves the other alone');
db()->prepare("INSERT INTO rule_usage_intervals (firewall_id, rule_key, period_start, period_end, packets, evidence, last_hit_at)
               VALUES (?, ?, '2026-01-01 10:00:00', '2026-01-01 12:00:00', 7, 'exact', '2026-01-01 11:45:00')")->execute([$fwD, rule_usage_key(['native_id' => $M('2')])]);
T::ok(rlc_last_use($fwD, 'filter', $M('2'), 'mvc')['evidence'] && !rlc_last_use($fwD, 'filter', $M('2'), 'legacy')['evidence'], 'the counters are the current copy\'s last use, never the old copy\'s');
$pgL = call_endpoint('rule_lifecycle.php', ['method' => 'GET', 'session' => $U['techA'], 'get' => ['view' => 'rule', 'id' => $fwD, 'kind' => 'filter', 'ref' => $M('2'), 'section' => 'legacy']]);
$pgM = call_endpoint('rule_lifecycle.php', ['method' => 'GET', 'session' => $U['techA'], 'get' => ['view' => 'rule', 'id' => $fwD, 'kind' => 'filter', 'ref' => $M('2')]]);
T::ok($pgL['status'] === 200 && str_contains($pgL['body'], 'Left by the upgrade') && str_contains($pgL['body'], 'Two copies') && str_contains($pgL['body'], 'name="section" value="legacy"')
      && $pgM['status'] === 200 && !str_contains($pgM['body'], 'Left by the upgrade') && str_contains($pgM['body'], 'name="section" value="mvc"'), 'the page shows the chosen copy, says there are two, and saves to the one shown');
$ps = call_endpoint('rule_lifecycle.php', ['session' => $U['techA'], 'post' => ['csrf' => str_repeat('k', 64), 'action' => 'save_meta', 'view' => 'rule', 'id' => $fwD, 'kind' => 'filter', 'ref' => $M('2'),
                                                                                'section' => 'legacy', 'justification' => 'Edited on the page'] + $base]);
T::ok(str_contains($ps['body'], 'Rule record saved') && rlc_meta_get($dl['id'])['justification'] === 'Edited on the page' && rlc_meta_get($dm['id'])['justification'] === $base['justification'], 'the form edits only that copy\'s record');
$rvD = call_endpoint('rules.php', ['method' => 'GET', 'session' => $U['admin'], 'get' => ['id' => $fwD]]);
T::ok(str_contains($rvD['body'], 'Edited on the page') && str_contains($rvD['body'], $base['justification']) && str_contains($rvD['body'], 'section=legacy'), 'the rule viewer shows each copy with its own record');
rl_backup($fwD, str_replace('Web servers, old copy', 'Web servers, old copy edited', $BOTH), time() - 60);
$c0 = fn(int $id, string $e) => rl_count('SELECT COUNT(*) FROM rule_metadata_history WHERE metadata_id = ? AND event = ?', [$id, $e]);
T::ok(rlc_observe_firewall($fwD)['changed'] === 1 && $c0($dl['id'], 'observed_change') === 1 && $c0($dm['id'], 'observed_change') === 0, 'a change to the old copy is history of its record only');
$vw = fn(string $x) => rules_viewer_build($x);
T::ok(rla_digest($vw($BOTH), 0) !== rla_digest($vw(str_replace('<description>Web servers</description>', '<description>Changed</description>', $BOTH)), 0)
      && rla_digest($vw($BOTH), 0) !== rla_digest($vw(str_replace('Web servers, old copy', 'Changed', $BOTH)), 0), 'temporary access notices a change to either copy');
rl_backup($fwD, $XML, time() - 50);
T::ok(rlc_observe_firewall($fwD)['missing'] === 1 && rlc_meta_get($dl['id'])['status'] === 'missing' && rlc_meta_get($dm['id'])['status'] === 'active', 'the old copy removed: its record is missing, the other stays active');
rlc_meta_archive($dm['id']);
// Only the old copy has a record. Removing that copy must not hand its record to the current one; an upgrade that moves the rule must.
$OLD = (string)preg_replace($CUR, '', $BOTH);
foreach ([[$BOTH, 'missing', 'legacy', 'one of two copies removed: the record does not jump to the other copy'],
          [$OLD, 'active', 'mvc', 'the rule moved from the old section to the current one: its record follows']] as [$first, $status, $section, $what]) {
    $fwM = rl_fw($first, $CUST['A']);
    $mv = rlc_meta_save($fwM, 'filter', $M('2'), $base, 'legacy');
    rl_backup($fwM, $XML, time() - 60);
    rlc_observe_firewall($fwM);
    $now = $mv['ok'] ? rlc_meta_get($mv['id']) : [];
    T::ok(($now['status'] ?? '') === $status && $now['section'] === $section && $c0($mv['id'], 'observed_moved') === ($status === 'active' ? 1 : 0), $what);
}
T::ok(isset(rlc_export_data($CUST['A'])['records'][0]['section']), 'the evidence export names the section');

// ---------------------------------------------------------------------------------------------------------------------
T::group('Recertification: reminder once, mutes, escalation, delegation');
$now = time();
db()->prepare('UPDATE rule_metadata SET review_due_on = ? WHERE id = ?')->execute([date('Y-m-d', $now + 3 * 86400), $r['id']]);
db()->prepare('UPDATE rule_metadata SET review_due_on = ? WHERE id = ?')->execute([date('Y-m-d', $now + 3 * 86400), $rNat['id']]);
alert_policy_set('rule.recert_due', $fwA, 'rule_meta:' . $rNat['id'], false, null, 'rule_lifecycle_test');
alert_policy_flush_cache();
$s1 = rlc_recert_step($now);
T::ok($s1['opened'] >= 2 && $s1['reminded'] >= 2, 'reviews open within the reminder lead time and send their reminder: ' . json_encode($s1));
$inc = fn(string $type, int $metaId) => rl_count("SELECT COUNT(*) FROM alert_incidents WHERE alert_type = ? AND object_key = ? AND status = 'open'", [$type, 'rule_meta:' . $metaId]);
T::ok($inc('rule.recert_due', $r['id']) === 1, 'the reminder is an incident through the alert engine');
T::ok($inc('rule.recert_due', $rNat['id']) === 0 && str_contains((string)db()->query('SELECT notify_note FROM rule_reviews WHERE metadata_id = ' . $rNat['id'])->fetchColumn(), 'muted'),
      'a muted condition raises nothing, and the review says why');
$s2 = rlc_recert_step($now + 120);
$opened = rl_count("SELECT COUNT(*) FROM alert_incident_events e JOIN alert_incidents i ON i.id = e.incident_id WHERE i.object_key = ? AND e.event = 'opened'", ['rule_meta:' . $r['id']]);
T::ok($s2['opened'] === 0 && $s2['reminded'] === 0 && $opened === 1
      && rl_count("SELECT COUNT(*) FROM rule_metadata_history WHERE metadata_id = ? AND event = 'reminder'", [$r['id']]) === 1,
      'the next run sends nothing again (one reminder per review, not one per run)');
T::eq(0, rlc_recert_step($now + 9 * 86400)['escalated'], 'no escalation before the due date plus the escalation delay');
$late = $now + 11 * 86400;   // due +3 days, escalation after 7 more
$s3 = rlc_recert_step($late);
T::ok($s3['escalated'] >= 1 && $inc('rule.recert_overdue', $r['id']) === 1, 'an overdue review escalates as rule.recert_overdue: ' . json_encode($s3));
T::ok(rlc_recert_step($late + 600)['escalated'] === 0, 'and escalates once');
$rev = (int)db()->query('SELECT id FROM rule_reviews WHERE status = "pending" AND metadata_id = ' . $r['id'])->fetchColumn();
rl_as($U['techA']);
T::ok(!rlc_review_delegate($rev, $U['ro']['user_id'])['ok'], 'a reviewer must hold rule.recertify (read-only users cannot be delegated a review)');
T::ok(!rlc_review_delegate($rev, $U['techB']['user_id'])['ok'], "a reviewer must be able to see the firewall's customer");
T::ok(rlc_review_delegate($rev, $U['tech']['user_id'])['ok'], 'delegated to another technician');
$d1 = rlc_review_decide($rev, 'keep', 'still needed');
T::ok(!$d1['ok'] && str_contains($d1['error'], 'delegated'), 'once delegated, the delegate (or an administrator) decides, not the delegator');
rl_as($U['tech']);
T::ok(!rlc_review_decide($rev, 'keep', '')['ok'], 'a decision needs a reason');
$d2 = rlc_review_decide($rev, 'keep', 'Confirmed with Jane, still needed');
$mr = rlc_meta_get($r['id']);
T::ok($d2['ok'] && $mr['review_due_on'] === date('Y-m-d', strtotime('+90 days')) && $inc('rule.recert_due', $r['id']) === 0 && $inc('rule.recert_overdue', $r['id']) === 0,
      'the delegate keeps it: next review one interval ahead, reminder and escalation resolved');
// expiry review
db()->prepare('UPDATE rule_metadata SET expires_on = ?, review_due_on = ? WHERE id = ?')->execute([date('Y-m-d', $now + 5 * 86400), date('Y-m-d', $now + 200 * 86400), $r3['id']]);
rlc_recert_step($now);
$rev3 = (int)db()->query('SELECT id FROM rule_reviews WHERE status = "pending" AND reason = "expiry" AND metadata_id = ' . $r3['id'])->fetchColumn();
T::ok($rev3 > 0, 'an approaching expiry opens an expiry review');
rl_as($U['techA']);
T::ok(!rlc_review_decide($rev3, 'keep', 'keep it')['ok'], 'keeping an expiring rule needs a renewal date');
$newExp = date('Y-m-d', $now + 365 * 86400);
T::ok(rlc_review_decide($rev3, 'keep', 'Renewed with the customer', $newExp)['ok'] && rlc_meta_get($r3['id'])['expires_on'] === $newExp, 'with a new expiry date it is renewed');

// ---------------------------------------------------------------------------------------------------------------------
T::group('Removal decision: a draft plan only');
rl_setting('policy_apply_lab_firewall_ids', (string)$fwA);
rl_backup($fwA, $XML, time() - 30);   // the rule as the editor expects it
rlc_observe_firewall($fwA);
$a0 = $applies($fwA);
$open = rlc_review_open($r['id']);
$revR = (int)db()->query('SELECT id FROM rule_reviews WHERE status = "pending" AND metadata_id = ' . $r['id'])->fetchColumn();
rl_as($U['techA']);
$dr = rlc_review_decide($revR, 'remove', 'Web servers moved to the cloud');
$dep = $dr['deployment_id'] ? policy_deployment_get($dr['deployment_id']) : null;
T::ok($open['ok'] && $dr['ok'] && $dep && $dep['status'] === 'planned' && $dep['approved_by'] === null && ($dep['targets'][0]['status'] ?? '') === 'planned',
      'remove creates a planned rule editor deployment, not approved: ' . ($dr['error'] ?? ''));
T::ok($applies($fwA) === $a0 && count(rlc_deployment_history($fwA, $M('2'))) === 1, 'nothing is queued for the firewall; the plan appears in the rule\'s planner history');
rlc_review_open($rNat['id']);
$revN = (int)db()->query('SELECT id FROM rule_reviews WHERE status = "pending" AND metadata_id = ' . $rNat['id'])->fetchColumn();
$dn = rlc_review_decide($revN, 'remove', 'Forward no longer used');
T::ok($dn['ok'] && $dn['deployment_id'] === 0 && str_contains($dn['error'], 'by hand'), 'a NAT removal is recorded and left to a manual plan (the editor plans filter rules only)');
rl_setting('policy_apply_lab_firewall_ids', '');

// ---------------------------------------------------------------------------------------------------------------------
T::group('Temporary access: time zones and DST');
$gap = rla_parse_local('2027-03-14 02:30', 'America/New_York');
T::ok(!$gap['ok'] && str_contains($gap['error'], 'does not exist'), 'a time skipped when clocks go forward is refused');
$twice = rla_parse_local('2026-11-01 01:30', 'America/New_York');
T::ok(!$twice['ok'] && str_contains($twice['error'], 'happens twice'), 'a time that happens twice when clocks go back is refused');
T::ok(!rla_parse_local('2027-03-14 00:30', 'Mars/Olympus')['ok'], 'an unknown timezone is refused');
$spring = rla_parse_local('2027-03-14T00:30', 'America/New_York');
T::ok($spring['ok'] && $spring['epoch'] === gmmktime(5, 30, 0, 3, 14, 2027), '00:30 EST on 2027-03-14 is 05:30 UTC');
T::ok(str_starts_with(rla_format($spring['epoch'] + 240 * 60, 'America/New_York'), '2027-03-14 05:30 EDT'), 'four hours later is 05:30 EDT: the duration is elapsed time across the change');
$fall = rla_parse_local('2027-11-07 00:30', 'America/New_York');
T::ok($fall['ok'] && str_starts_with(rla_format($fall['epoch'] + 240 * 60, 'America/New_York'), '2027-11-07 03:30 EST'), 'and 03:30 EST across the autumn change');
T::ok(rla_parse_local('2027-03-14 02:30', 'Europe/London')['ok'], 'the same wall time is fine in a zone without that change');

// ---------------------------------------------------------------------------------------------------------------------
T::group('Temporary access: request, binding, approval');
$fwL = rl_fw($XML, $CUST['A']);
rl_setting('policy_apply_lab_firewall_ids', (string)$fwL);
$req = fn(array $over = []) => $over + ['interface' => 'lan', 'protocol' => 'tcp', 'source' => '198.51.100.77', 'destination' => 'any', 'port' => '22',
    'starts_local' => gmdate('Y-m-d H:i'), 'timezone' => 'UTC', 'duration_minutes' => '60', 'reason' => 'Vendor maintenance of the NAS',
    'customer_authorization' => 'Approved by Jane (customer IT), call 2026-12-29', 'ticket_ref' => 'CS-2001'];
rl_as($U['techA']);
T::ok(!rla_request($fwL, $req(['source' => 'any']))['ok'], 'temporary access never opens to any source');
T::ok(!rla_request($fwL, $req(['duration_minutes' => '20000']))['ok'], 'at most seven days');
T::ok(rla_request($fwB, $req())['errors'] === ['Firewall not found'], "another customer's firewall is not found");
$a0 = $applies($fwL);
$q1 = rla_request($fwL, $req());
$g = rl_grant($q1['id']);
$act = policy_deployment_get((int)$g['activation_deployment_id']);
T::ok($q1['ok'] && !$q1['errors'] && $g['status'] === 'requested' && $act['status'] === 'planned' && (int)$act['targets'][0]['approvable'] === 1,
      'a request plans the activation (approvable, not approved): ' . implode('; ', $q1['errors']));
$revCh = json_decode((string)$g['reversion_changes'], true);
T::ok($revCh && $revCh[0]['op'] === 'delete' && $g['binding_hash'] === rla_binding($g) && $applies($fwL) === $a0,
      'the reversion is planned too (a delete on the projected configuration), both bound; nothing queued');
T::ok(!policy_deployment_approve((int)$g['activation_deployment_id'])['ok'] && !policy_deployment_execute((int)$g['activation_deployment_id'])['ok']
      && !policy_deployment_schedule((int)$g['activation_deployment_id'], date('Y-m-d H:i', time() + 3600))['ok'],
      'the generic deployment pages cannot approve, start or schedule an access activation');
T::ok(!rla_approve($q1['id'])['ok'], 'a technician cannot approve (rule.access.approve is for administrators)');
$pa = call_endpoint('rule_lifecycle.php', ['session' => $U['techA'], 'post' => ['csrf' => str_repeat('k', 64), 'action' => 'access_approve', 'grant' => $q1['id']]]);
T::ok(in_array($pa['status'], [302, 403], true) && rl_grant($q1['id'])['status'] === 'requested', 'nor on the page');
rl_setting('policy_two_person', 'all');
rl_as($U['admin']);
$q2 = rla_request($fwL, $req(['source' => '198.51.100.78']));
$tp = rla_approve($q2['id']);
T::ok(!$tp['ok'] && str_contains($tp['error'], 'Two-person'), 'two-person approval applies: the requester cannot approve their own access');
rla_withdraw($q2['id'], 'cancelled', 'test');
rl_setting('policy_two_person', 'off');
T::ok(rl_grant($q2['id'])['status'] === 'cancelled' && policy_deployment_get((int)rl_grant($q2['id'])['activation_deployment_id'])['status'] === 'cancelled', 'a cancelled request cancels its activation');
$ap = rla_approve($q1['id']);
$g = rl_grant($q1['id']);
T::ok($ap['ok'] && $g['status'] === 'scheduled' && $g['approval_hash'] === $g['binding_hash'] && policy_deployment_get((int)$g['activation_deployment_id'])['status'] === 'approved',
      'an administrator approves: the activation deployment is approved and the reversion pre-approved (approval_hash = binding): ' . ($ap['error'] ?? ''));

// ---------------------------------------------------------------------------------------------------------------------
T::group('Temporary access: pause, activation, post-check');
$_SESSION = [];
rl_setting('instance_paused', '1');
$held = rule_lifecycle_step(time());
T::ok(!empty($held['held']) && rl_grant($q1['id'])['status'] === 'scheduled' && $applies($fwL) === $a0, 'a paused instance holds: nothing is dispatched');
rl_setting('instance_paused', null);
$st = rule_lifecycle_step(time());
$g = rl_grant($q1['id']);
T::ok(empty($st['held']) && $g['status'] === 'activating' && $applies($fwL) === $a0 + 1, 'at the start the activation is dispatched: ' . json_encode($st['access'] ?? []));
rl_succeed($fwL, (int)$g['activation_deployment_id']);
T::eq('succeeded', rl_target((int)$g['activation_deployment_id'])['status'] ?? '', 'the activation deployment confirmed through the policy pipeline');
rule_lifecycle_step(time());
$g = rl_grant($q1['id']);
T::ok($g['status'] === 'active' && $g['active_digest'] && $g['rule_fingerprint'] && str_contains((string)$g['post_check_detail'], 'present once'),
      'post-check: the rule is present once in the read-back, and the rest of the rule set is fingerprinted');

// ---------------------------------------------------------------------------------------------------------------------
T::group('Temporary access: no silent extension');
$ends = (int)$g['ends_epoch'];
db()->prepare('UPDATE rule_access_grants SET ends_epoch = ends_epoch + 86400 WHERE id = ?')->execute([$q1['id']]);
T::eq('unresolved', rla_expire(rl_grant($q1['id']), $ends + 86400 + 60), 'a record whose expiry was changed after approval is not acted on');
T::ok(rl_grant($q1['id'])['unresolved_code'] === 'binding' && rl_grant($q1['id'])['reversion_deployment_id'] === null, 'it is flagged (binding), and no reversion is started under the old approval');
db()->prepare("UPDATE rule_access_grants SET ends_epoch = ?, status = 'active', unresolved_code = NULL, unresolved_reason = NULL WHERE id = ?")->execute([$ends, $q1['id']]);
alert_resolve('rule.access_unresolved', $fwL, 'access_grant:' . $q1['id'], 'test reset');
$st = rule_lifecycle_step($ends - 60);
T::ok(rl_grant($q1['id'])['status'] === 'active' && rl_grant($q1['id'])['expiry_backup_requested_at'] !== null, 'before expiry it stays active, and a configuration read is requested for the expiry');

// ---------------------------------------------------------------------------------------------------------------------
T::group('Temporary access: expiry while offline');
db()->prepare("UPDATE firewalls SET status = 'offline', last_checkin = NOW() - INTERVAL 2 HOUR WHERE id = ?")->execute([$fwL]);
$a1 = $applies($fwL);
rule_lifecycle_step($ends + 60);
$g = rl_grant($q1['id']);
$incOpen = fn(int $id) => rl_count("SELECT COUNT(*) FROM alert_incidents WHERE alert_type = 'rule.access_unresolved' AND object_key = ? AND status = 'open'", ['access_grant:' . $id]);
T::ok($g['status'] === 'unresolved' && $g['unresolved_code'] === 'offline' && $incOpen($q1['id']) === 1 && $g['revoked_at'] === null && (int)$g['ends_epoch'] === $ends,
      'offline at expiry: unresolved, escalated as an incident, not revoked, expiry unchanged');
T::ok($applies($fwL) === $a1 && $g['reversion_deployment_id'] === null, 'no reversion is dispatched to an offline firewall');
$openedEv = fn() => rl_count("SELECT COUNT(*) FROM alert_incident_events e JOIN alert_incidents i ON i.id = e.incident_id WHERE i.object_key = ? AND e.event = 'opened'", ['access_grant:' . $q1['id']]);
$before = [$openedEv(), rl_count("SELECT COUNT(*) FROM audit_log WHERE action = 'rule.access.unresolved' AND object_id = ?", [(string)$q1['id']])];
rule_lifecycle_step($ends + 300);
rule_lifecycle_step($ends + 420);
T::ok([$openedEv(), rl_count("SELECT COUNT(*) FROM audit_log WHERE action = 'rule.access.unresolved' AND object_id = ?", [(string)$q1['id']])] === $before && $before[1] === 2,
      'the escalation is not repeated while the cause is the same: ' . json_encode($before));

// ---------------------------------------------------------------------------------------------------------------------
T::group('Temporary access: back online, pre-approved reversion, revoked only after a later read');
rl_checkin($fwL);
$active = rla_backup_xml((int)$g['active_backup_id']);
rl_backup($fwL, (string)$active, $ends);        // the configuration read taken at expiry
rule_lifecycle_step($ends + 600);
$g = rl_grant($q1['id']);
$rd = $g['reversion_deployment_id'] ? policy_deployment_get((int)$g['reversion_deployment_id']) : null;
T::ok($g['status'] === 'reverting' && $rd && $rd['mode'] === 'remove' && str_contains((string)$rd['approved_by'], 'pre-approved') && $applies($fwL) === $a1 + 1,
      'back online and unchanged: the removal is planned from the real configuration, matched to the approved diff and started: ' . ($g['detail'] ?? ''));
T::ok($g['revoked_at'] === null, 'not revoked while the reversion runs');
rl_succeed($fwL, (int)$g['reversion_deployment_id']);
rule_lifecycle_step($ends + 900);
$g = rl_grant($q1['id']);
T::ok($g['status'] === 'revoked' && (int)$g['revoked_confirmed_backup_id'] === (int)rl_target((int)$g['reversion_deployment_id'])['verify_backup_id'] && $incOpen($q1['id']) === 0,
      'revoked once the read-back after the reversion no longer holds the rule; the incident is resolved');

// ---------------------------------------------------------------------------------------------------------------------
T::group('Temporary access: expiry after the firewall changed');
rl_as($U['techA']);
$q3 = rla_request($fwL, $req(['source' => '198.51.100.79', 'port' => '443']));
rl_as($U['admin']);
T::ok($q3['ok'] && rla_approve($q3['id'])['ok'], 'a second request is approved');
$_SESSION = [];
rule_lifecycle_step(time());
$g3 = rl_grant($q3['id']);
rl_succeed($fwL, (int)$g3['activation_deployment_id']);
rule_lifecycle_step(time());
$g3 = rl_grant($q3['id']);
T::eq('active', $g3['status'], 'activated and post-checked');
$e3 = (int)$g3['ends_epoch'];
$edited = str_replace('<description>LAN out</description>', '<description>LAN out (changed meanwhile)</description>', (string)rla_backup_xml((int)$g3['active_backup_id']));
rl_backup($fwL, $edited, $e3);
$a2 = $applies($fwL);
rule_lifecycle_step($e3 + 60);
$g3 = rl_grant($q3['id']);
T::ok($g3['status'] === 'unresolved' && $g3['unresolved_code'] === 'config_changed' && $g3['reversion_deployment_id'] === null && $incOpen($q3['id']) === 1 && $applies($fwL) === $a2,
      'another rule changed after activation: unresolved and escalated; the pre-approved reversion is not used');
rl_as($U['admin']);
$pr = rla_plan_removal($q3['id']);
$pd = $pr['ok'] ? policy_deployment_get($pr['deployment_id']) : null;
T::ok($pr['ok'] && $pd && $pd['status'] === 'planned' && $pd['mode'] === 'remove' && $pd['approved_by'] === null && rl_grant($q3['id'])['status'] === 'unresolved' && $applies($fwL) === $a2,
      'Plan removal for review creates an ordinary removal deployment that still needs approval; the access stays unresolved');
$_SESSION = [];
rule_lifecycle_step($e3 + 600);
T::eq('unresolved', rl_grant($q3['id'])['status'], 'the scheduler never marks it revoked while the removal waits for review');

// ---------------------------------------------------------------------------------------------------------------------
T::group('Temporary access: a request is never activated without approval');
rl_as($U['techA']);
$q4 = rla_request($fwL, $req(['source' => '198.51.100.80']));
$_SESSION = [];
$a3 = $applies($fwL);
rule_lifecycle_step(time() + 120);
T::ok(rl_grant($q4['id'])['status'] === 'requested' && $applies($fwL) === $a3, 'an unapproved request is not activated at its start (a maintenance window or mute changes nothing here)');

// ---------------------------------------------------------------------------------------------------------------------
T::group('Evidence export: scoped, redacted');
rl_as($U['admin']);
rlc_meta_save($fwA, 'filter', $M('4'), ['justification' => '=HYPERLINK("x") password=hunter2', 'ticket_url' => 'https://tickets.example/secret-path/123'] + $base);
rl_as($U['techA']);
$ex = rlc_export_data();
$json = json_encode($ex);
T::ok(count($ex['records']) >= 4 && !array_filter($ex['records'], fn($m) => $m['firewall'] === rlc_firewall($fwB)['hostname']), "customer A's records only");
T::ok(!str_contains($json, 'hunter2') && !str_contains($json, 'secret-path') && str_contains($json, '[redacted]'), 'credentials and ticket URL paths are redacted');
T::ok(count($ex['grants']) >= 3 && count($ex['reviews']) >= 3, 'reviews and temporary access are in the evidence');
$csv = rlc_export_csv($ex, 'records');
T::ok(str_contains($csv, "\"'=HYPERLINK"), 'a CSV cell cannot start a formula');
$pg = call_endpoint('rule_lifecycle.php', ['method' => 'GET', 'session' => $U['techB'], 'get' => ['export' => 'json']]);
$j = json_decode($pg['body'], true);
T::ok($pg['status'] === 200 && is_array($j) && !array_filter($j['records'] ?? [], fn($m) => in_array($m['firewall'], [rlc_firewall($fwA)['hostname'], rlc_firewall($fwL)['hostname']], true)),
      "the page export for customer B's technician holds none of customer A's records");
T::ok(rl_count("SELECT COUNT(*) FROM audit_log WHERE action = 'rule.lifecycle.export' AND user_id = ?", [$U['techB']['user_id']]) === 1, 'exports are audited');

// ---------------------------------------------------------------------------------------------------------------------
T::group('Registration');
T::ok(isset(ALERT_TYPES['rule.access_unresolved']) && isset(alert_policy_catalogue()['rule.recert_due']) && isset(alert_policy_catalogue()['rule.recert_overdue']),
      'the three conditions are known incident types and can be muted per rule or grant');
T::ok((int)db()->query("SELECT COUNT(*) FROM scheduled_tasks WHERE task_name = 'rule_lifecycle' AND script_path = 'cron/rule_lifecycle.php'")->fetchColumn() === 1, 'the scheduler is registered');

exit(T::summary());
