<?php
/**
 * Provider contract and registry (provider-contract/1) and the capability matrix.
 *
 *   - the contract: allow-listed immutable requests, typed responses and the closed set of error categories;
 *   - the registry: OPNsense and pfSense agent providers wrapping the existing adapters, the contract operations equal
 *     to what platform_action_capability() maps;
 *   - fail closed at scheduling (queue_firewall_command, build_structured_command) and at delivery (the real
 *     check-in) for unknown and conflicting family, unsupported actions and agents below an action's minimum version,
 *     including a rolling upgrade where the agent goes below the minimum after the command was queued;
 *   - rows queued before this gate existed (legacy direct inserts, no action) still deliver under the existing gates;
 *   - the typed agent transport, and that no other transport exists;
 *   - the capability matrix: per-action grades, write policy never from the level, the generated document current,
 *     the staff page and the device card.
 *
 *   tests/lib/make_test_db.sh && DB_NAME=opnsense_fw_test php tests/provider_registry_test.php
 */

require_once __DIR__ . '/bootstrap.php';
require_once TEST_ROOT . '/inc/bootstrap_agent.php';
require_once TEST_ROOT . '/inc/crypto.php';
require_once TEST_ROOT . '/inc/agent_commands.php';
require_once TEST_ROOT . '/inc/platform/platform.php';
require_once TEST_ROOT . '/inc/providers/capabilities.php';

$made = ['firewalls' => [], 'users' => []];
register_shutdown_function(function () use (&$made) {
    foreach ($made['firewalls'] as $id) {
        foreach (['firewall_commands', 'firewall_agents', 'agent_request_nonces', 'audit_log', 'system_logs'] as $t) {
            try { db()->prepare("DELETE FROM {$t} WHERE firewall_id = ?")->execute([$id]); } catch (Throwable $e) {}
        }
        db()->prepare('DELETE FROM firewalls WHERE id = ?')->execute([$id]);
    }
    foreach ($made['users'] as $id) {
        try { db()->prepare('DELETE FROM audit_log WHERE user_id = ?')->execute([$id]); } catch (Throwable $e) {}
        db()->prepare('DELETE FROM users WHERE id = ?')->execute([$id]);
    }
});

/** A firewall with agent credentials, so the real check-in can be driven for it. */
function pr_fw(array $cols): array {
    global $made;
    $key = opnmgr_random_secret(32);
    $secret = opnmgr_random_secret(32);
    $cols = array_merge(['hostname' => '__pr_' . bin2hex(random_bytes(3)) . '__', 'hardware_id' => md5(random_bytes(8)),
        'ip_address' => '198.51.100.61', 'status' => 'online', 'agent_api_key' => opnmgr_encrypt($key),
        'agent_api_secret' => opnmgr_encrypt($secret), 'api_key_confirmed' => 1], $cols);
    $ph = implode(',', array_fill(0, count($cols), '?'));
    db()->prepare('INSERT INTO firewalls (' . implode(',', array_keys($cols)) . ", api_key_issued_at) VALUES ($ph, NOW())")->execute(array_values($cols));
    $id = (int)db()->lastInsertId();
    $made['firewalls'][] = $id;
    return ['row' => platform_firewall($id), 'id' => $id, 'hw' => $cols['hardware_id'], 'key' => $key, 'secret' => $secret];
}

/** Signed exactly as both agents sign a check-in. */
function pr_checkin(array $fw, array $payload): array {
    $body = json_encode(array_merge(['hardware_id' => $fw['hw']], $payload));
    $ts = (string)time();
    $nonce = bin2hex(random_bytes(12));
    $sig = hash_hmac('sha256', implode("\n", ['POST', '/agent_checkin.php', $ts, $nonce, hash('sha256', $body)]), $fw['secret']);
    return call_endpoint('agent_checkin.php', ['body' => $body, 'headers' => ['X-OPNMGR-API-Key' => $fw['key'],
        'X-OPNMGR-Timestamp' => $ts, 'X-OPNMGR-Nonce' => $nonce, 'X-OPNMGR-Signature' => $sig]]);
}

function pr_direct(int $fwId, array $cols): int {
    $cols = ['firewall_id' => $fwId, 'status' => 'pending', 'description' => '__pr__'] + $cols;
    $ph = implode(',', array_fill(0, count($cols), '?'));
    db()->prepare('INSERT INTO firewall_commands (' . implode(',', array_keys($cols)) . ") VALUES ($ph)")->execute(array_values($cols));
    return (int)db()->lastInsertId();
}

function pr_status(int $cmdId): array {
    return db()->query('SELECT status, result FROM firewall_commands WHERE id = ' . $cmdId)->fetch(PDO::FETCH_ASSOC) ?: [];
}

$now = date('Y-m-d H:i:s');
$opnPlatform = ['family' => 'opnsense', 'agent_flavor' => 'opnsense-plugin', 'product_version' => '26.7.8',
                'markers' => ['opnsense_version_bin' => true, 'pfsense_globals' => false]];
$pfPlatform = ['family' => 'pfsense', 'agent_flavor' => 'pfsense-agent', 'product_version' => '2.9.2-RELEASE',
               'markers' => ['pfsense_globals' => true, 'plus_globals' => false, 'opnsense_version_bin' => false],
               'probes' => ['php' => true, 'pfssh' => true, 'pfsense_config_restore' => true]];

// ===========================================================================
T::group('Contract: versioned, allow-listed, immutable, typed');
T::eq('provider-contract/1', PROVIDER_CONTRACT_VERSION, 'the contract has a version string');
T::eq(['unsupported_action', 'unknown_family', 'conflicting_family', 'incompatible_version', 'credential_expired',
       'transport_failure', 'permission_denied'], array_map(fn($c) => $c->value, ProviderErrorCategory::cases()),
      'the error categories are the closed set the contract names');
$req = new ProviderRequest('ping', 5, ['target' => '192.0.2.1']);
T::ok($req->operation === 'ping' && $req->params === ['target' => '192.0.2.1'] && $req->contractVersion === 'provider-contract/1',
      'a request carries an allow-listed operation and flat parameters');
$threw = function (callable $f): bool { try { $f(); return false; } catch (Throwable $e) { return true; } };
foreach (['ProviderRequest', 'ProviderResponse', 'ProviderError', 'ProviderDescriptor'] as $cls) {
    $rc = new ReflectionClass($cls);
    T::ok($rc->isFinal() && !array_filter($rc->getProperties(), fn(ReflectionProperty $p) => !$p->isReadOnly()), "{$cls}: final, every property readonly");
}
T::ok($threw(fn() => new ProviderRequest('rm -rf /', 5)), 'an operation outside the allow-list cannot even be built');
T::ok($threw(fn() => new ProviderRequest('ping', 5, ['target' => ['nested']])), 'parameters must be flat scalars');
T::ok($threw(fn() => new ProviderRequest('ping', 5, [], 'provider-contract/2')), 'a request for another contract version is refused');
T::ok($threw(fn() => new ProviderRequest('ping', 0)), 'a request needs a firewall');
$fail = ProviderResponse::failure(ProviderErrorCategory::TransportFailure, 'x');
T::ok(!$fail->ok && $fail->error !== null && $fail->toArray()['error']['category'] === 'transport_failure', 'failures are typed');
T::ok(ProviderResponse::success(['a' => 1])->toArray() === ['ok' => true, 'data' => ['a' => 1], 'error' => null], 'success carries data and no error');

// ===========================================================================
T::group('Registry: two agent providers, delegating to the existing adapters');
$reg = provider_registry();
T::eq(['opnsense-agent', 'pfsense-agent'], array_keys($reg), 'exactly the OPNsense and pfSense agent providers');
foreach ($reg as $p) {
    T::ok($p->transport === 'agent' && $p->contractVersion === PROVIDER_CONTRACT_VERSION, "{$p->id}: agent transport, contract v1");
    T::ok(platform_adapter($p->family)->family() === $p->family && platform_adapter($p->family)->agentFlavor() === $p->agentFlavor,
          "{$p->id}: same family and agent flavour as its platform adapter");
    foreach (['deviceIdentity', 'authentication', 'inventory', 'telemetry', 'configIngestion', 'policyTranslation', 'preview',
              'application', 'verification', 'recovery'] as $concern) {
        T::ok(!empty($p->$concern), "{$p->id}: describes {$concern}");
    }
}
$mapped = [];
foreach (array_keys(provider_operation_catalog()) as $op) {
    if ($op !== 'raw_shell') {
        $mapped[$op] = platform_action_capability($op);
    }
}
T::ok(!in_array(null, $mapped, true), 'every contract operation is an action platform_action_capability() maps');
foreach (provider_operation_catalog() as $op => $m) {
    if ($op !== 'raw_shell' && $mapped[$op] !== $m['capability']) {
        T::ok(false, "{$op} exercises the same capability in both catalogues");
    }
}
T::eq('command.raw', provider_operation_catalog()['raw_shell']['capability'], 'raw shell is graded as command.raw');
$src = (string)file_get_contents(TEST_ROOT . '/inc/platform/platform.php');
preg_match('/function platform_action_capability.*?default\s*=>\s*null/s', $src, $m);
preg_match_all("/'([a-z_]+)'/", $m[0] ?? '', $acts);
T::eq([], array_values(array_diff(array_unique($acts[1]), array_keys(provider_operation_catalog()))),
      'and every action platform_action_capability() maps is a contract operation');
T::ok(class_exists('AgentQueueTransport') && (new AgentQueueTransport())->kind() === 'agent', 'the agent queue is a typed ProviderTransport');
$transports = array_values(array_filter(get_declared_classes(), fn($c) => in_array('ProviderTransport', class_implements($c) ?: [], true)));
T::eq(['AgentQueueTransport'], $transports, 'and the only one: no vendor API transport is implemented');
require_once TEST_ROOT . '/inc/speedtest.php';
require_once TEST_ROOT . '/inc/security/emergency.php';
T::eq(SPEEDTEST_PFSENSE_MIN_AGENT, $reg['pfsense-agent']->minAgentVersion['speedtest_run'], 'pfSense speed test minimum = inc/speedtest.php');
T::eq(EMERGENCY_PFSENSE_MIN_AGENT, $reg['pfsense-agent']->minAgentVersion['emergency_block'], 'pfSense emergency block minimum = inc/security/emergency.php');
$dep = (string)file_get_contents(TEST_ROOT . '/inc/policy/deploy.php');
T::ok(str_contains($dep, "\$min = \$family === 'pfsense' ? '" . $reg['pfsense-agent']->minAgentVersion['policy_apply'] . "' : '" . $reg['opnsense-agent']->minAgentVersion['policy_apply'] . "';"),
      'policy apply minimums = policy_agent_apply_ready()');

// ===========================================================================
T::group('Fail closed at scheduling');
$opn = pr_fw(['platform_family' => 'opnsense', 'platform_os_version' => '26.7.8', 'platform_verified_at' => $now,
              'platform_detection_confidence' => 'high', 'agent_version' => '1.9.9', 'agent_flavor' => 'opnsense-plugin']);
$unk = pr_fw([]);
$conf = pr_fw(['platform_detection_conflict' => 'agent says pfsense; config says opnsense']);
$wrongAgent = pr_fw(['platform_family' => 'opnsense', 'platform_verified_at' => $now, 'agent_version' => '1.0.8', 'agent_flavor' => 'pfsense-agent']);
$pfOld = pr_fw(['platform_family' => 'pfsense', 'platform_edition' => 'community', 'platform_os_version' => '2.9.2-RELEASE',
                'platform_verified_at' => $now, 'agent_version' => '1.0.5', 'agent_flavor' => 'pfsense-agent']);

$gate = fn(array $fw, ?string $action, int $raw = 0) => provider_gate($fw['row'], ['action' => $action, 'is_raw' => $raw]);
T::eq(null, $gate($opn, 'service_restart'), 'a verified OPNsense firewall passes the registry for a catalogue write');
T::eq('unknown_family', $gate($unk, 'reboot')?->category->value, 'unknown family: a write is refused as unknown_family');
T::eq('unknown_family', $gate($unk, null, 1)?->category->value, 'unknown family: raw shell is refused');
T::eq(null, $gate($unk, 'ping'), 'unknown family: a discovery read (legacy behaviour) still passes, so the platform can be established');
T::eq(null, $gate($unk, 'backup_upload'), 'unknown family: a backup (whose root element identifies the platform) still passes');
T::eq('conflicting_family', $gate($conf, 'service_restart')?->category->value, 'conflicting evidence: refused as conflicting_family');
T::eq('conflicting_family', $gate($wrongAgent, 'service_restart')?->category->value, 'a pfSense agent reporting for an OPNsense firewall: a write is refused as conflicting_family');
T::eq('unsupported_action', $gate($opn, 'format_disk')?->category->value, 'an action outside the contract: unsupported_action');
T::eq('incompatible_version', $gate($pfOld, 'speedtest_run')?->category->value, 'pfSense agent 1.0.5 and a speed test (needs 1.0.6): incompatible_version');
T::eq('incompatible_version', $gate($pfOld, 'emergency_block')?->category->value, 'and an emergency block (needs 1.0.7)');
T::eq(null, $gate($pfOld, 'emergency_unblock'), 'an unblock is never held back by version (it removes a block)');
T::eq('incompatible_version', provider_gate(array_merge($opn['row'], ['agent_version' => '1.9.0']), ['action' => 'policy_apply', 'is_raw' => 0])?->category->value,
      'OPNsense agent 1.9.0 and a policy apply (needs 1.9.1): incompatible_version');
T::eq('incompatible_version', provider_gate(array_merge($opn['row'], ['agent_version' => '']), ['action' => 'policy_apply', 'is_raw' => 0])?->category->value,
      'an unknown agent version fails closed where a minimum exists');

$q = queue_firewall_command($unk['id'], '/sbin/shutdown -r +1', 'reboot', ['is_raw' => false, 'action' => 'reboot', 'risk' => 'HIGH']);
T::ok(!$q['ok'] && $q['error_category'] === 'unknown_family', 'queue_firewall_command refuses a write to an unknown family, with the category');
$q = queue_firewall_command($conf['id'], 'uptime', 'raw', ['is_raw' => true]);
T::ok(!$q['ok'] && $q['error_category'] === 'conflicting_family', 'and raw shell to a conflicting family');
$q = queue_firewall_command($pfOld['id'], 'run_speedtest', 'speed', ['is_raw' => false, 'action' => 'speedtest_run', 'risk' => 'LOW', 'command_type' => 'speedtest']);
T::ok(!$q['ok'] && $q['error_category'] === 'incompatible_version' && str_contains($q['error'], '1.0.6'), 'and a speed test for an agent below 1.0.6, naming the minimum');
$a = db()->prepare("SELECT COUNT(*) FROM audit_log WHERE action = 'command.queue' AND firewall_id = ? AND message LIKE '%needs pfsense agent 1.0.6%'");
$a->execute([$pfOld['id']]);
T::ok((int)$a->fetchColumn() === 1, 'the refusal is audited');
$b = build_structured_command('reboot', [], $unk['row']);
T::ok(!$b['ok'], 'build_structured_command refuses a reboot of an unknown family');
$b = build_structured_command('ping', ['target' => '192.0.2.1'], $unk['row']);
T::ok($b['ok'], 'and still builds a ping (unchanged)');
$b = build_structured_command('service_restart', ['service' => 'unbound'], $opn['row']);
T::ok($b['ok'] && str_contains($b['command'], 'configctl'), 'an OPNsense service restart builds exactly as before');

// ===========================================================================
T::group('Fail closed at delivery (real check-in), and old rows still deliver');
// Rows inserted the way legacy endpoints and pre-registry code did: no action, is_raw default 1; or a structured
// action. They predate this gate and must keep their existing outcome.
$oldRaw = pr_direct($opn['id'], ['command' => 'uptime']);
$oldBackup = pr_direct($opn['id'], ['command' => 'true', 'action' => 'backup_upload', 'is_raw' => 0, 'risk_level' => 'LOW']);
$oldStatus = pr_direct($opn['id'], ['command' => '/usr/local/sbin/configctl service status', 'action' => 'service_status', 'is_raw' => 0]);
$r = pr_checkin($opn, ['agent_version' => '1.9.9', 'opnsense_version' => '26.7.8', 'uptime' => '1 day', 'platform' => $opnPlatform]);
T::eq(200, $r['status'], 'OPNsense check-in accepted');
$ids = array_map('intval', array_column($r['json']['queued_commands'] ?? [], 'id'));
T::ok(in_array($oldRaw, $ids, true) && in_array($oldBackup, $ids, true) && in_array($oldStatus, $ids, true),
      'rows queued before the registry (raw legacy insert, backup, service status) are all delivered as before');

$unkRaw = pr_direct($unk['id'], ['command' => 'uptime']);
$unkReboot = pr_direct($unk['id'], ['command' => '/sbin/shutdown -r +1', 'action' => 'reboot', 'is_raw' => 0, 'risk_level' => 'HIGH']);
$unkBackup = pr_direct($unk['id'], ['command' => 'true', 'action' => 'backup_upload', 'is_raw' => 0]);
$r = pr_checkin($unk, ['agent_version' => '0.9.0', 'uptime' => '1 day']);
$ids = array_map('intval', array_column($r['json']['queued_commands'] ?? [], 'id'));
T::ok(!in_array($unkRaw, $ids, true) && !in_array($unkReboot, $ids, true), 'unknown family: raw shell and a reboot are not handed out');
T::ok(str_contains((string)pr_status($unkReboot)['result'], '(unknown_family)') && pr_status($unkReboot)['status'] === 'failed',
      'the reboot is closed as failed with the unknown_family category');
T::ok(in_array($unkBackup, $ids, true), 'a backup is still delivered to the unverified firewall (how its platform is found)');

// Rolling upgrade: the speed test was queued while the pfSense agent was 1.0.6, then the firewall reports 1.0.5
// (reinstalled from an older package). At delivery the registry judges the firewall as it is now.
$pfRoll = pr_fw(['platform_family' => 'pfsense', 'platform_edition' => 'community', 'platform_os_version' => '2.9.2-RELEASE',
                 'platform_verified_at' => $now, 'agent_version' => '1.0.6', 'agent_flavor' => 'pfsense-agent',
                 'platform_probe' => json_encode(['php' => true, 'pfssh' => true])]);
$q = queue_firewall_command($pfRoll['id'], 'run_speedtest', 'speed', ['is_raw' => false, 'action' => 'speedtest_run', 'risk' => 'LOW', 'command_type' => 'speedtest']);
T::ok($q['ok'], 'with agent 1.0.6 the speed test is queued');
$keep = pr_direct($pfRoll['id'], ['command' => '/usr/local/etc/rc.d/opnmgr_agent.sh status', 'action' => 'agent_status', 'is_raw' => 0]);
$r = pr_checkin($pfRoll, ['agent_version' => '1.0.5', 'opnsense_version' => '2.9.2-RELEASE', 'uptime' => '1 day', 'platform' => $pfPlatform]);
T::eq(200, $r['status'], 'pfSense check-in with agent 1.0.5 accepted');
$ids = array_map('intval', array_column($r['json']['queued_commands'] ?? [], 'id'));
T::ok(!in_array((int)$q['command_id'], $ids, true), 'the speed test queued for 1.0.6 is not handed to the 1.0.5 agent');
$st = pr_status((int)$q['command_id']);
T::ok($st['status'] === 'failed' && str_contains((string)$st['result'], '(incompatible_version)') && str_contains((string)$st['result'], '1.0.6'),
      'it is closed as failed: incompatible_version, naming the minimum');
T::ok(in_array($keep, $ids, true), 'an agent status for the same firewall is still delivered');

// ===========================================================================
T::group('Typed agent transport');
$saved = $_SESSION ?? [];
db()->prepare('INSERT INTO users (username, password, role, is_active) VALUES (?, "x", "readonly", 1)')->execute(['__pr_ro_' . bin2hex(random_bytes(3))]);
$made['users'][] = $roId = (int)db()->lastInsertId();
db()->prepare('INSERT INTO users (username, password, role, is_active) VALUES (?, "x", "technician", 1)')->execute(['__pr_tech_' . bin2hex(random_bytes(3))]);
$made['users'][] = $techId = (int)db()->lastInsertId();
$t = new AgentQueueTransport();
$_SESSION = ['user_id' => $roId, 'username' => 'ro', 'role' => 'readonly'];
$res = $t->request(new ProviderRequest('service_restart', $opn['id'], ['service' => 'unbound']));
T::ok(!$res->ok && $res->error->category === ProviderErrorCategory::PermissionDenied, 'a read-only user is refused: permission_denied');
$_SESSION = ['user_id' => $techId, 'username' => 'tech', 'role' => 'technician'];
$res = $t->request(new ProviderRequest('service_restart', $opn['id'], ['service' => 'unbound']));
T::ok($res->ok && $res->data['command_id'] > 0, 'a technician queues an OPNsense service restart through the transport');
$row = db()->query('SELECT action, is_raw, command FROM firewall_commands WHERE id = ' . (int)($res->data['command_id'] ?? 0))->fetch(PDO::FETCH_ASSOC);
T::ok(($row['action'] ?? '') === 'service_restart' && (int)$row['is_raw'] === 0 && str_contains((string)$row['command'], 'configctl'),
      'as a structured row whose shell came from the OPNsense adapter');
$res = $t->request(new ProviderRequest('ping', $unk['id'], ['target' => '192.0.2.1']));
T::ok($res->ok, 'a ping to an unknown family is still allowed (discovery read)');
$res = $t->request(new ProviderRequest('service_restart', $unk['id'], ['service' => 'unbound']));
T::ok(!$res->ok && $res->error->category === ProviderErrorCategory::UnknownFamily, 'a restart on an unknown family: unknown_family');
$res = $t->request(new ProviderRequest('policy_apply', $opn['id']));
T::ok(!$res->ok && $res->error->category === ProviderErrorCategory::UnsupportedAction, 'policy apply is not offered by the transport: it keeps its own pipeline');
$res = $t->request(new ProviderRequest('ping', 2147483000, ['target' => '192.0.2.1']));
T::ok(!$res->ok && $res->error->category === ProviderErrorCategory::TransportFailure, 'a missing firewall: transport_failure');
db()->prepare('INSERT INTO customers (name) VALUES (?)')->execute(['__pr_scope_customer__']);
$scopeCust = (int)db()->lastInsertId();
db()->prepare('INSERT INTO user_customer_scopes (user_id, customer_id) VALUES (?, ?)')->execute([$techId, $scopeCust]);
scope_cache_forget();
$before = (int)db()->query('SELECT COUNT(*) FROM firewall_commands WHERE firewall_id = ' . $opn['id'])->fetchColumn();
$res = $t->request(new ProviderRequest('ping', $opn['id'], ['target' => '192.0.2.1']));
T::ok(!$res->ok && $res->error->category === ProviderErrorCategory::TransportFailure && $res->error->message === 'Firewall not found.'
      && (int)db()->query('SELECT COUNT(*) FROM firewall_commands WHERE firewall_id = ' . $opn['id'])->fetchColumn() === $before,
      'a firewall outside the technician\'s customer scope answers like a missing one, and nothing is queued');
db()->prepare('DELETE FROM user_customer_scopes WHERE user_id = ?')->execute([$techId]);
db()->prepare('DELETE FROM customers WHERE id = ?')->execute([$scopeCust]);
scope_cache_forget();
$_SESSION = $saved;

// ===========================================================================
T::group('Capability discovery for one firewall');
$av = provider_operation_availability($opn['row']);
T::ok($av['service_restart']['available'] && $av['ping']['available'], 'a verified OPNsense firewall: restart and ping available');
T::ok(!$av['policy_apply']['available'], 'policy apply is not (needs the 1.8 probe), with a reason: ' . $av['policy_apply']['reason']);
$av = provider_operation_availability($unk['row']);
T::ok(!$av['reboot']['available'] && $av['reboot']['category'] === 'unknown_family', 'an unknown firewall: reboot unavailable as unknown_family');
$av = provider_operation_availability($pfOld['row']);
T::ok(!$av['speedtest_run']['available'] && $av['speedtest_run']['category'] === 'incompatible_version', 'pfSense 1.0.5: speed test unavailable as incompatible_version');
T::ok(!$av['service_restart']['available'] && str_starts_with((string)$av['service_restart']['category'], 'platform_'),
      'and an untested pfSense write off the lab list is unavailable by the existing platform gate');

// ===========================================================================
T::group('Capability matrix');
$matrix = provider_capability_matrix();
$targets = array_keys(provider_capability_targets());
T::eq(['opnsense', 'pfsense-ce', 'pfsense-plus'], $targets, 'three targets: OPNsense, pfSense CE, pfSense Plus');
T::eq(count(provider_capability_actions()) * 3, count($matrix), 'every action graded for every target');
$allowedImpl = ['implemented', 'unsupported', 'unknown', 'license_limited'];
$allowedEv = ['none', 'fixture_tested', 'lab_verified', 'production_validated'];
$bad = array_filter($matrix, fn($r) => !in_array($r['implementation'], $allowedImpl, true) || !in_array($r['evidence'], $allowedEv, true)
    || !in_array($r['level'], [1, 2, 3, 4, 5], true) || $r['required_permission'] === '');
T::eq([], array_values($bad), 'implementation and evidence are separate fields with their allowed values; every row has a level and permission');
$plus = array_filter($matrix, fn($r) => $r['target'] === 'pfsense-plus');
T::ok(!array_filter($plus, fn($r) => in_array($r['evidence'], ['lab_verified', 'production_validated'], true) || $r['implementation'] === 'implemented'),
      'pfSense Plus: never implemented-and-known, never lab or production evidence');
T::ok(!array_filter($matrix, fn($r) => $r['family'] === 'pfsense' && $r['evidence'] === 'production_validated'), 'no pfSense row claims production validation');
foreach ($matrix as $r) {
    $expect = provider_capability_write_policy($r['class'], $r['implementation'], $r['evidence']);
    if ($r['write_policy'] !== $expect) {
        T::ok(false, "write policy of {$r['target']}/{$r['action']} follows its own grade");
    }
}
// Never from the level: every level-5 write still depends on its own evidence.
$l5 = array_filter($matrix, fn($r) => $r['level'] === 5 && $r['class'] === 'write' && $r['implementation'] === 'implemented');
T::ok(count(array_unique(array_column($l5, 'write_policy'))) > 1, 'level-5 writes do not share one policy: the grade decides, not the level');
T::eq('lab_devices_only', provider_capability_write_policy('write', 'implemented', 'fixture_tested'), 'an implemented write with fixture tests only: lab devices only');
T::eq('refused', provider_capability_write_policy('write', 'license_limited', 'none'), 'a licence-limited action is refused');
$find = function (string $t, string $a) use ($matrix): array {
    foreach ($matrix as $r) { if ($r['target'] === $t && $r['action'] === $a) { return $r; } }
    return [];
};
T::ok($find('pfsense-ce', 'service_restart')['evidence'] === 'lab_verified' && $find('pfsense-ce', 'service_restart')['evidence_date'] === '2026-12-22',
      'seed: pfSense CE service control lab-verified 2026-12-22 (roadmap fleet.pfsense)');
T::eq('fixture_tested', $find('opnsense', 'restore_config')['evidence'], 'seed: OPNsense restore only fixture-tested (never run on OPNsense)');
T::eq('fixture_tested', $find('opnsense', 'emergency_block')['evidence'], 'seed: OPNsense emergency block not run on a device');
T::eq('license_limited', $find('pfsense-plus', 'controller.nexus')['implementation'], 'Netgate Nexus is licence-limited on Plus, and not used');
T::eq('fixture_tested', $find('opnsense', 'snapshot.build')['evidence'], 'the new snapshot is fixture-tested only, even on OPNsense');
foreach ($matrix as $r) {
    if ($r['evidence'] !== 'none' && $r['evidence_source'] === '') {
        T::ok(false, "{$r['target']}/{$r['action']} cites its evidence");
    }
    if ($r['evidence_date'] !== null && !preg_match('/^\d{4}-\d{2}-\d{2}$/', $r['evidence_date'])) {
        T::ok(false, "{$r['target']}/{$r['action']} date is a date");
    }
}
foreach (provider_capability_actions() as $op => $a) {
    $cat = agent_command_catalog()[$op] ?? null;
    if ($cat !== null && $a['permission'] !== risk_to_capability((string)$cat['risk'])) {
        T::ok(false, "{$op}: matrix permission = the capability its risk needs");
    }
}
T::ok(isset(opnmgr_permission_matrix()['platform.view']), 'the matrix is read with the existing platform.view capability');
exec('php ' . escapeshellarg(TEST_ROOT . '/scripts/capability_matrix.php') . ' --check 2>&1', $out, $rc);
T::eq(0, $rc, 'docs/CAPABILITY_MATRIX.md is current (' . implode(' ', $out) . ')');
$md = (string)file_get_contents(TEST_ROOT . '/docs/CAPABILITY_MATRIX.md');
T::ok(str_contains($md, 'provider-contract/1') && str_contains($md, '| pfSense Plus | 39 | 0 | 0 |'), 'the document states the contract and Plus has no lab or production evidence');

// ===========================================================================
T::group('Pages: the matrix and the device card');
$sess = fn(int $id, string $role) => ['user_id' => $id, 'username' => 'u' . $id, 'role' => $role, 'session_version' => 0, 'twofa_verified' => true,
    'login_time' => time(), 'last_activity' => time(), 'last_regenerated' => time(), 'csrf_token' => str_repeat('c', 64)];
$p = call_endpoint('capabilities.php', ['method' => 'GET', 'session' => $sess($roId, 'readonly'), 'get' => ['target' => 'pfsense-ce', 'level' => '5']]);
T::ok($p['status'] === 200 && str_contains($p['body'], 'Capability matrix') && str_contains($p['body'], 'service_restart')
      && !str_contains($p['body'], 'Platform probe') && str_contains($p['body'], 'Lab verified'), 'a read-only user sees the matrix, filtered to pfSense CE level 5');
T::ok(str_contains($p['body'], '<caption class="visually-hidden">') && str_contains($p['body'], 'scope="col"') && str_contains($p['body'], 'role="search"'),
      'the table has a caption and header scopes; the filter is a named search landmark');
T::ok(str_contains($p['body'], 'Write: lab devices only') || str_contains($p['body'], 'Write (validated)'), 'writes show their policy');
$p = call_endpoint('capabilities.php', ['method' => 'GET', 'session' => $sess($roId, 'readonly'), 'get' => ['target' => 'pfsense-plus', 'q' => 'nexus']]);
T::ok(str_contains($p['body'], 'Licence limited') && str_contains($p['body'], 'separately licensed'), 'an unavailable action explains why');
$p = call_endpoint('capabilities.php', ['method' => 'GET', 'get' => []]);
T::ok($p['status'] !== 200 || !str_contains($p['body'], 'service_restart'), 'signed out: no matrix');
T::ok(!preg_match('/\sstyle=["\']|<style|<script(?![^>]*nonce)/i', (string)file_get_contents(TEST_ROOT . '/capabilities.php')), 'capabilities.php has no inline styles or un-nonced scripts');
$d = call_endpoint('firewall_details.php', ['method' => 'GET', 'session' => $sess($roId, 'readonly'), 'get' => ['id' => $pfOld['id']]]);
T::ok($d['status'] === 200 && str_contains($d['body'], 'id="fd-caps-h"') && str_contains($d['body'], '[incompatible_version] speedtest_run needs pfsense agent 1.0.6'),
      'firewall details shows the Capabilities card with the reason a speed test is unavailable');
T::ok(str_contains($d['body'], 'pfsense-agent provider'), 'and names the provider');

exit(T::summary());
