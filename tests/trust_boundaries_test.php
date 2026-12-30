<?php
/**
 * Trust boundaries, end to end, with simulated agents and synthetic organisations (staff roles only).
 *
 * One suite that walks every boundary between a person, the manager and a managed firewall, through the real
 * endpoints, and checks the audit trail each one leaves:
 *
 *   1. Remote actions by role: readonly is refused everything; a technician may queue LOW/MEDIUM actions only on
 *      firewalls in its customer scope; reboots and firewall deletion are administrator-only and their refusals are
 *      audited. Agent updates (firewall page and bulk) follow the rollout stage for technicians and administrators
 *      alike; only an administrator overrides it, with an audited reason.
 *   2. Enrolment tokens: an expired, unknown or already used token enrols nothing and is audited; a fresh one enrols
 *      once.
 *   3. Removed devices: once an administrator deletes a firewall, its agent's signed check-ins are refused, and a
 *      check-in signed with a wrong secret or carrying another key is refused while the firewall exists.
 *   4. Configuration approval: with two-person approval on, the planner cannot approve their own deployment; another
 *      administrator can; readonly and technician accounts hold no approval capability.
 *
 *   tests/lib/make_test_db.sh && DB_NAME=opnsense_fw_test php tests/trust_boundaries_test.php
 *
 * Synthetic data only: documentation addresses (192.0.2.0/24, 198.51.100.0/24), example.test names, keys generated
 * here. No firewall, network or production path is touched; the agent package is built into a temporary directory.
 */

// Before anything reads .env: a release key of this run's own, a documentation manager URL, a scratch downloads dir.
$releaseKp = sodium_crypto_sign_keypair();
$releaseSk = sodium_crypto_sign_secretkey($releaseKp);
putenv('OPNMGR_RELEASE_SIGNING_KEY=' . base64_encode($releaseSk));
putenv('APP_URL=https://manager.example.test');
$work = sys_get_temp_dir() . '/opnmgr-trust-' . getmypid();
$downloads = $work . '/downloads';
@mkdir($downloads . '/plugins', 0700, true);
putenv('OPNMGR_DOWNLOADS_DIR=' . $downloads);
putenv('OPNMGR_AGENT_PACKAGE_DIR=' . $downloads . '/plugins');

require_once __DIR__ . '/bootstrap.php';
require_once TEST_ROOT . '/inc/bootstrap_agent.php';
require_once TEST_ROOT . '/inc/auth.php';
require_once TEST_ROOT . '/inc/permissions.php';
require_once TEST_ROOT . '/inc/crypto.php';
require_once TEST_ROOT . '/inc/agent_auth.php';
require_once TEST_ROOT . '/inc/agent_package.php';
require_once TEST_ROOT . '/inc/release_manifest.php';
require_once TEST_ROOT . '/inc/policy/policy.php';
require_once TEST_ROOT . '/inc/bulk_ops.php';
require_once TEST_ROOT . '/inc/agent_rollout.php';
require_once TEST_ROOT . '/inc/agent_update.php';

if (strpos((string)db()->query('SELECT DATABASE()')->fetchColumn(), 'opnsense_fw_test') !== 0) {
    fwrite(STDERR, "Refusing: not connected to a test database\n");
    exit(2);
}

$made = ['fw' => [], 'users' => [], 'customers' => [], 'tokens' => [], 'templates' => []];
$saved = db()->query("SELECT name, value FROM settings WHERE name IN ('policy_apply_lab_firewall_ids','policy_manager_source_ips','policy_max_backup_age_minutes','policy_two_person','agent_rollout_stage','agent_rollout_version')")
    ->fetchAll(PDO::FETCH_KEY_PAIR);
$restoreMode = test_set_agent_auth_mode('require_signed');
register_shutdown_function(function () use (&$made, $work, $saved, $restoreMode) {
    foreach ($made['templates'] as $t) {
        foreach (['policy_deployments', 'policy_assignments', 'policy_template_revisions', 'policy_variable_values'] as $tb) {
            try { db()->prepare("DELETE FROM {$tb} WHERE template_id = ?")->execute([$t]); } catch (Throwable $e) {}
        }
        db()->prepare('DELETE FROM policy_templates WHERE id = ?')->execute([$t]);
    }
    foreach ($made['fw'] as $id) {
        foreach (['agent_request_nonces', 'firewall_commands', 'audit_log', 'bulk_operation_targets', 'firewall_agents', 'system_logs', 'backups', 'enrollment_tokens',
                  'policy_deployment_targets', 'policy_firewall_locks', 'policy_firewall_state'] as $t) {
            try { db()->prepare("DELETE FROM {$t} WHERE firewall_id = ?")->execute([$id]); } catch (Throwable $e) {}
        }
        db()->prepare('DELETE FROM firewalls WHERE id = ?')->execute([$id]);
    }
    foreach ($made['tokens'] as $t) { db()->prepare('DELETE FROM enrollment_tokens WHERE token = ?')->execute([$t]); }
    foreach ($made['users'] as $u) {
        db()->prepare('DELETE FROM user_customer_scopes WHERE user_id = ?')->execute([$u]);
        db()->prepare('DELETE FROM audit_log WHERE user_id = ?')->execute([$u]);
        db()->prepare('DELETE FROM bulk_operations WHERE created_by_user_id = ?')->execute([$u]);
        db()->prepare('DELETE FROM users WHERE id = ?')->execute([$u]);
    }
    foreach ($made['customers'] as $c) { db()->prepare('DELETE FROM customers WHERE id = ?')->execute([$c]); }
    db()->exec("DELETE FROM settings WHERE name = 'policy_two_person'");
    foreach ($saved as $k => $v) {
        db()->prepare('INSERT INTO settings (name, value) VALUES (?,?) ON DUPLICATE KEY UPDATE value = VALUES(value)')->execute([$k, $v]);
    }
    $restoreMode();
    exec('rm -rf ' . escapeshellarg($work));
});

$CSRF = str_repeat('c', 64);

/** A staff session (admin, technician or readonly), optionally scoped to some customers. */
function tb_session(string $role, array $customerIds = []): array {
    global $made, $CSRF;
    $name = '__tb_' . $role . bin2hex(random_bytes(3));
    db()->prepare('INSERT INTO users (username, password, role, is_active, totp_secret) VALUES (?, "x", ?, 1, "JBSWY3DPEHPK3PXP")')->execute([$name, $role]);
    $id = (int)db()->lastInsertId();
    $made['users'][] = $id;
    foreach ($customerIds as $c) {
        db()->prepare('INSERT INTO user_customer_scopes (user_id, customer_id) VALUES (?, ?)')->execute([$id, $c]);
    }
    return ['user_id' => $id, 'username' => $name, 'role' => $role, 'session_version' => 0, 'twofa_verified' => true,
            'login_time' => time(), 'last_activity' => time(), 'last_regenerated' => time(), 'csrf_token' => $CSRF];
}

function tb_customer(string $name): int {
    global $made;
    db()->prepare('INSERT INTO customers (name, email) VALUES (?, ?)')->execute([$name . bin2hex(random_bytes(2)), 'noc@example.test']);
    $id = (int)db()->lastInsertId();
    $made['customers'][] = $id;
    return $id;
}

/** A firewall with agent credentials; returns [id, hardware_id, api_key, api_secret]. */
function tb_firewall(string $ip, ?int $customerId = null, bool $credentials = true): array {
    global $made;
    $hw = $credentials ? md5('tb-' . random_bytes(8)) : null;
    $key = opnmgr_random_secret(32);
    $sec = opnmgr_random_secret(32);
    db()->prepare("INSERT INTO firewalls (hostname, hardware_id, ip_address, customer_id, agent_api_key, agent_api_secret, api_key_confirmed,
                       api_key_issued_at, agent_signing_supported, status, platform_family, platform_verified_at, last_checkin, agent_version)
                   VALUES (?, ?, ?, ?, ?, ?, ?, NOW(), ?, 'online', 'opnsense', NOW(), ?, '1.9.8')")
        ->execute(['tb-' . bin2hex(random_bytes(3)) . '.example.test', $hw, $ip, $customerId,
                   $credentials ? opnmgr_encrypt($key) : null, $credentials ? opnmgr_encrypt($sec) : null,
                   $credentials ? 1 : 0, $credentials ? 1 : 0, $credentials ? date('Y-m-d H:i:s') : null]);
    $id = (int)db()->lastInsertId();
    $made['fw'][] = $id;
    return [$id, $hw, $key, $sec];
}

/** A signed agent check-in, as agent 1.9.x sends it. */
function tb_checkin(int $fwId, string $hw, string $key, string $sec, array $extra = []): array {
    $body = json_encode(['firewall_id' => $fwId, 'hardware_id' => $hw, 'agent_version' => '1.9.8'] + $extra);
    $ts = (string)time();
    $n = bin2hex(random_bytes(12));
    return call_endpoint('agent_checkin.php', ['body' => $body, 'remote_addr' => '198.51.100.20', 'headers' => [
        'X-OPNMGR-API-Key' => $key, 'X-OPNMGR-Timestamp' => $ts, 'X-OPNMGR-Nonce' => $n,
        'X-OPNMGR-Signature' => hash_hmac('sha256', implode("\n", ['POST', '/agent_checkin.php', $ts, $n, hash('sha256', $body)]), $sec)]]);
}

function tb_audit(string $action, array $where = []): int {
    $sql = 'SELECT COUNT(*) FROM audit_log WHERE action = ?';
    $p = [$action];
    foreach ($where as $col => $v) { $sql .= " AND {$col} = ?"; $p[] = $v; }
    $q = db()->prepare($sql);
    $q->execute($p);
    return (int)$q->fetchColumn();
}

$cmds = function (int $fwId): int {
    $q = db()->prepare('SELECT COUNT(*) FROM firewall_commands WHERE firewall_id = ?');
    $q->execute([$fwId]);
    return (int)$q->fetchColumn();
};

// Two synthetic organisations, one firewall each.
$acme = tb_customer('__tb_Acme ');
$globex = tb_customer('__tb_Globex ');
[$fwA, $hwA, $keyA, $secA] = tb_firewall('192.0.2.10', $acme);
[$fwB] = tb_firewall('192.0.2.20', $globex);

$admin = tb_session('admin');
$tech = tb_session('technician');                 // unscoped: every customer
$techAcme = tb_session('technician', [$acme]);    // scoped to Acme only
$ro = tb_session('readonly');

// ===========================================================================
T::group('1. remote actions: operator permissions versus read-only, and customer scope');

$qa = fn(array $s, int $fw, string $action) => call_endpoint('api/queue_action.php', ['session' => $s,
    'body' => json_encode(['firewall_id' => $fw, 'action' => $action, 'parameters' => [], 'csrf_token' => $CSRF])]);

$r = $qa($ro, $fwA, 'agent_status');
T::ok($r['status'] === 403 && $cmds($fwA) === 0, "readonly: even a LOW diagnostic is refused, nothing queued ({$r['status']})");
T::eq(1, tb_audit('authz.denied', ['user_id' => $ro['user_id'], 'success' => 0]), 'the refusal is audited (authz.denied) against the readonly account');

$r = $qa($tech, $fwA, 'agent_status');
T::ok($r['status'] === 200 && $cmds($fwA) === 1, "technician: a LOW diagnostic is queued ({$r['status']})");
T::eq(1, tb_audit('command.action', ['user_id' => $tech['user_id'], 'firewall_id' => $fwA, 'success' => 1]), 'and audited (command.action) with the user and the firewall');
$r = $qa($tech, $fwA, 'reboot');
T::ok($r['status'] === 403 && $cmds($fwA) === 1, "technician: a HIGH action (reboot) is refused ({$r['status']})");
T::eq(1, tb_audit('authz.denied', ['user_id' => $tech['user_id'], 'firewall_id' => $fwA]), 'that refusal is audited too');

$r = $qa($techAcme, $fwA, 'agent_status');
T::ok($r['status'] === 200 && $cmds($fwA) === 2, "scoped technician: allowed on its own customer's firewall ({$r['status']})");
$r = $qa($techAcme, $fwB, 'agent_status');
T::ok($r['status'] === 404 && $cmds($fwB) === 0, "scoped technician: another customer's firewall is 'not found', nothing queued ({$r['status']})");
T::eq(1, tb_audit('authz.scope_denied', ['user_id' => $techAcme['user_id'], 'firewall_id' => $fwB, 'success' => 0]), 'the scope refusal is audited (authz.scope_denied)');

// Agent updates run as root on the firewall. Since 3.150.0 the firewall page and bulk operations apply one rule:
// agent.update (administrators and technicians), the firewall in the user's customer scope, and the rollout gate the
// check-in offer uses. A version outside the gate (held, or pilot-only on a non-pilot) needs an administrator's
// override with a reason, which is audited.
[$rc, , $err] = (function () use ($work) {
    $p = proc_open(['sh', TEST_ROOT . '/scripts/build_agent_package.sh'], [1 => ['pipe', 'w'], 2 => ['pipe', 'w']], $pipes, TEST_ROOT,
        array_merge(getenv(), ['OUT_DIR' => $work . '/build']));
    $o = stream_get_contents($pipes[1]); $e = stream_get_contents($pipes[2]);
    fclose($pipes[1]); fclose($pipes[2]);
    return [proc_close($p), $o, $e];
})();
$built = $work . '/build/' . agent_package_name(AGENT_VERSION);
T::ok($rc === 0 && is_file($built), 'precondition: the agent package builds ' . trim((string)$err));
agent_package_stage_local($built, ['source' => 'test-build'], $downloads . '/plugins');
copy(TEST_ROOT . '/downloads/plugins/install_opnmanager_agent.sh', $downloads . '/plugins/install_opnmanager_agent.sh');
$signed = sign_release_manifest(build_release_manifest($downloads));
file_put_contents($downloads . '/manifest.json', json_encode($signed['envelope'], JSON_UNESCAPED_SLASHES));

$setStage = function (string $stage, string $version): void {
    foreach (['agent_rollout_stage' => $stage, 'agent_rollout_version' => $version] as $k => $v) {
        db()->prepare('INSERT INTO settings (name, value) VALUES (?,?) ON DUPLICATE KEY UPDATE value = VALUES(value)')->execute([$k, $v]);
    }
};
$setStage('held', '');
$agentCmds = function (int $fwId): int {
    $q = db()->prepare("SELECT COUNT(*) FROM firewall_commands WHERE firewall_id = ? AND action = 'agent_update'");
    $q->execute([$fwId]);
    return (int)$q->fetchColumn();
};
$clearAgentCmds = function (int $fwId): void {
    db()->prepare("DELETE FROM firewall_commands WHERE firewall_id = ? AND action = 'agent_update'")->execute([$fwId]);
};
$upd = fn(array $s, int $fw, string $reason = '') => call_endpoint('api/trigger_agent_update.php', ['session' => $s,
    'body' => json_encode(['firewall_id' => $fw, 'csrf' => $CSRF] + ($reason !== '' ? ['override_reason' => $reason] : []))]);

$before = tb_audit('authz.denied', ['user_id' => $ro['user_id'], 'firewall_id' => $fwA]);
$r = $upd($ro, $fwA);
T::ok($r['status'] === 403 && $agentCmds($fwA) === 0, "readonly: an agent update is refused, nothing queued ({$r['status']})");
T::eq($before + 1, tb_audit('authz.denied', ['user_id' => $ro['user_id'], 'firewall_id' => $fwA]), 'and audited (authz.denied)');

// Held (the clean-install stage): nobody updates by a plain click, administrators included.
foreach ([[$tech, 'technician'], [$admin, 'admin']] as [$s, $label]) {
    $r = $upd($s, $fwA);
    T::ok($r['status'] === 409 && ($r['json']['code'] ?? '') === 'rollout_held' && $agentCmds($fwA) === 0,
          "{$label}: a held version is refused, nothing queued ({$r['status']})");
}
T::eq(2, tb_audit('agent.update.held', ['firewall_id' => $fwA, 'success' => 0]), 'each refusal is audited (agent.update.held)');
T::ok(($upd($tech, $fwA)['json']['can_override'] ?? null) === false && ($upd($admin, $fwA)['json']['can_override'] ?? null) === true,
      'the refusal tells an administrator, and only an administrator, that it can override');
$r = $upd($tech, $fwA, 'customer asked for it today');
T::ok($r['status'] === 409 && str_contains((string)($r['json']['message'] ?? ''), 'Only an administrator') && $agentCmds($fwA) === 0,
      "technician: an override reason does not lift the hold ({$r['status']})");
$r = $upd($admin, $fwA, 'too short');
T::ok($r['status'] === 409 && str_contains((string)($r['json']['message'] ?? ''), 'at least 10 characters') && $agentCmds($fwA) === 0,
      "admin: an override needs a reason of at least 10 characters ({$r['status']})");
T::eq(0, tb_audit('agent.update.rollout_override', ['firewall_id' => $fwA]), 'no override recorded so far');

$r = $upd($admin, $fwA, 'Vendor fix for a crash on this site');
$row = db()->query("SELECT action, status, parameters FROM firewall_commands WHERE firewall_id = {$fwA} ORDER BY id DESC LIMIT 1")->fetch(PDO::FETCH_ASSOC);
T::ok($r['status'] === 200 && ($r['json']['override'] ?? null) === true && ($row['action'] ?? '') === 'agent_update' && ($row['status'] ?? '') === 'pending',
      "admin with a reason: the verified agent update is queued ({$r['status']}) " . substr($r['body'], 0, 160));
$q = db()->prepare("SELECT user_id, metadata FROM audit_log WHERE action = 'agent.update.rollout_override' AND firewall_id = ?");
$q->execute([$fwA]);
$ov = $q->fetchAll(PDO::FETCH_ASSOC);
$ovMeta = json_decode((string)($ov[0]['metadata'] ?? ''), true);
T::ok(count($ov) === 1 && (int)$ov[0]['user_id'] === $admin['user_id'] && ($ovMeta['reason'] ?? '') === 'Vendor fix for a crash on this site'
      && ($ovMeta['stage'] ?? '') === 'held' && ($ovMeta['version'] ?? '') === AGENT_VERSION,
      'the override is audited (agent.update.rollout_override) with the administrator, the reason, the stage and the version');
T::ok(tb_audit('command.action', ['user_id' => $admin['user_id'], 'firewall_id' => $fwA]) >= 1, 'and the command itself (command.action)');
$clearAgentCmds($fwA);

// Pilot stage: only pilot firewalls; then fleet: everyone in scope.
$setStage('pilot', AGENT_VERSION);
$r = $upd($tech, $fwA);
T::ok($r['status'] === 409 && $agentCmds($fwA) === 0 && str_contains((string)($r['json']['message'] ?? ''), 'pilot'),
      "pilot stage: a technician cannot update a firewall that is not a pilot ({$r['status']})");
db()->prepare('UPDATE firewalls SET agent_rollout_pilot = 1 WHERE id = ?')->execute([$fwA]);
$r = $upd($tech, $fwA);
T::ok($r['status'] === 200 && $agentCmds($fwA) === 1 && ($r['json']['override'] ?? null) === false,
      "pilot stage: a technician updates a pilot firewall ({$r['status']})");
T::ok(tb_audit('command.action', ['user_id' => $tech['user_id'], 'firewall_id' => $fwA]) >= 2, 'audited (command.action) with the technician');
$clearAgentCmds($fwA);
db()->prepare('UPDATE firewalls SET agent_rollout_pilot = 0 WHERE id = ?')->execute([$fwA]);
$setStage('fleet', AGENT_VERSION);
$r = $upd($techAcme, $fwA);
T::ok($r['status'] === 200 && $agentCmds($fwA) === 1, "fleet stage: a scoped technician updates its own customer's firewall ({$r['status']})");
$clearAgentCmds($fwA);
$before = tb_audit('authz.scope_denied', ['user_id' => $techAcme['user_id'], 'firewall_id' => $fwB]);
$r = $upd($techAcme, $fwB);
T::ok($r['status'] === 404 && $agentCmds($fwB) === 0, "scoped technician: another customer's firewall is 'not found', nothing queued ({$r['status']})");
T::eq($before + 1, tb_audit('authz.scope_denied', ['user_id' => $techAcme['user_id'], 'firewall_id' => $fwB]), 'and audited (authz.scope_denied)');
// A newer package than the promoted version is not covered by the stage.
$setStage('fleet', '1.0.0');
$r = $upd($tech, $fwA);
T::ok($r['status'] === 409 && $agentCmds($fwA) === 0, "a package newer than the promoted version is held ({$r['status']})");

// Bulk operations: the same gate per firewall, and the customer scope per firewall.
$as = function (array $s): void {
    $_SESSION = $s;
    auth_sync_session(true);
    scope_cache_forget();
};
$setStage('held', '');
$as($tech);
$b = bulk_execute('agent_update', [$fwA]);
$t = db()->query('SELECT status, detail FROM bulk_operation_targets WHERE bulk_id = ' . (int)$b['bulk_id'])->fetch(PDO::FETCH_ASSOC);
T::ok($b['ok'] && $b['queued'] === 0 && ($t['status'] ?? '') === 'failed' && str_contains((string)$t['detail'], 'held') && $agentCmds($fwA) === 0,
      'bulk, held: a technician\'s agent update is refused per firewall, nothing queued');
$b = bulk_execute('agent_update', [$fwA], ['override_reason' => 'customer asked for it today']);
T::ok($b['ok'] && $b['queued'] === 0 && $agentCmds($fwA) === 0, 'bulk, held: a technician\'s override reason is not accepted');
$as($admin);
$b = bulk_execute('agent_update', [$fwA], ['override_reason' => 'Vendor fix rolled out by hand']);
T::ok($b['ok'] && $b['queued'] === 1 && $agentCmds($fwA) === 1, 'bulk, held: an administrator with a reason updates');
T::eq(2, tb_audit('agent.update.rollout_override', ['firewall_id' => $fwA, 'user_id' => $admin['user_id']]), 'and the override is audited per firewall');
$clearAgentCmds($fwA);
$setStage('fleet', AGENT_VERSION);
$as($tech);
$b = bulk_execute('agent_update', [$fwA]);
T::ok($b['ok'] && $b['queued'] === 1 && $agentCmds($fwA) === 1, 'bulk, fleet stage: a technician updates');
$clearAgentCmds($fwA);
$as($techAcme);
$b = bulk_execute('agent_update', [$fwA, $fwB]);
T::ok(!$b['ok'] && $agentCmds($fwA) === 0 && $agentCmds($fwB) === 0, 'bulk: a scoped technician naming another customer\'s firewall runs nothing');
$before = tb_audit('authz.scope_denied', ['user_id' => $techAcme['user_id'], 'firewall_id' => $fwB]);
[$st, $detail] = bulk_run_target(bulk_operation_catalog()['agent_update'], $fwB, [], null, 0);
T::ok($st === 'skipped' && $detail === 'Outside your customer scope' && $agentCmds($fwB) === 0,
      'bulk: each target is checked against the scope again as it runs (another customer\'s firewall is skipped)');
T::eq($before + 1, tb_audit('authz.scope_denied', ['user_id' => $techAcme['user_id'], 'firewall_id' => $fwB]), 'and audited (authz.scope_denied)');
$as([]);
$setStage('held', '');

// Reboots are administrator-only (requireAdmin()).
$rb = fn(array $s, int $fw) => call_endpoint('api/reboot_firewall.php', ['session' => $s, 'body' => json_encode(['firewall_id' => $fw, 'csrf' => $CSRF])]);
$before = $cmds($fwB);
T::ok($rb($ro, $fwB)['status'] === 403 && $rb($tech, $fwB)['status'] === 403 && $cmds($fwB) === $before, 'readonly and technician: a reboot is refused');
$r = $rb($admin, $fwB);
T::ok($r['status'] === 200 && $cmds($fwB) === $before + 1, "admin: a reboot is queued ({$r['status']})");
T::ok(tb_audit('command.action', ['user_id' => $admin['user_id'], 'firewall_id' => $fwB]) >= 1, 'and audited');
// Since 3.150.0 a requireAdmin() refusal is audited authz.denied too, once per user and page every ten minutes.
T::eq(1, tb_audit('authz.denied', ['user_id' => $tech['user_id'], 'object_type' => 'page', 'object_id' => 'reboot_firewall.php', 'success' => 0]),
      'the technician\'s refusal is audited (authz.denied) with the page');
T::eq(1, tb_audit('authz.denied', ['user_id' => $ro['user_id'], 'object_type' => 'page', 'object_id' => 'reboot_firewall.php']), 'and the readonly one');
$recent = $tech + ['authz_admin_denied_at' => [$tech['user_id'] . '|reboot_firewall.php' => time() - 60]];
T::ok($rb($recent, $fwB)['status'] === 403 && tb_audit('authz.denied', ['user_id' => $tech['user_id'], 'object_id' => 'reboot_firewall.php']) === 1,
      'a repeat within ten minutes is refused the same way but not audited again (no log flood)');
$stale = $tech + ['authz_admin_denied_at' => [$tech['user_id'] . '|reboot_firewall.php' => time() - 601]];
T::ok($rb($stale, $fwB)['status'] === 403 && tb_audit('authz.denied', ['user_id' => $tech['user_id'], 'object_id' => 'reboot_firewall.php']) === 2,
      'after ten minutes the next refusal is audited again');

// ===========================================================================
T::group('2. enrolment tokens');
$enrolAuditFrom = (int)db()->query('SELECT COALESCE(MAX(id), 0) FROM audit_log')->fetchColumn();

[$fwE] = tb_firewall('198.51.100.30', $acme, false);
$token = function (string $expires) use ($fwE, &$made): string {
    $t = bin2hex(random_bytes(32));
    db()->prepare("INSERT INTO enrollment_tokens (token, firewall_id, expires_at, used) VALUES (?, ?, {$expires}, 0)")->execute([$t, $fwE]);
    $made['tokens'][] = $t;
    return $t;
};
$enrol = fn(string $t, string $hw) => call_endpoint('agent_enroll.php', ['remote_addr' => '198.51.100.30',
    'body' => json_encode(['token' => $t, 'hardware_id' => $hw, 'hostname' => 'enrol.example.test', 'agent_version' => '1.9.8'])]);
$hwOf = fn() => (string)db()->query("SELECT COALESCE(hardware_id, '') FROM firewalls WHERE id = {$fwE}")->fetchColumn();

$expired = $token('DATE_SUB(NOW(), INTERVAL 1 MINUTE)');
$r = $enrol($expired, md5('expired'));
T::ok($r['status'] === 400 && str_contains((string)($r['json']['message'] ?? ''), 'expired'), "an expired token is refused ({$r['status']})");
T::ok($hwOf() === '' && (int)db()->query("SELECT used FROM enrollment_tokens WHERE token = '{$expired}'")->fetchColumn() === 0,
      'the firewall is not bound and the token is not consumed');
$r = $enrol(bin2hex(random_bytes(32)), md5('unknown'));
T::ok($r['status'] === 404 && $hwOf() === '', "an unknown token is refused ({$r['status']})");

$fresh = $token('DATE_ADD(NOW(), INTERVAL 1 HOUR)');
$hwNew = md5('fresh-' . random_bytes(4));
$r = $enrol($fresh, $hwNew);
T::ok($r['status'] === 200 && !empty($r['json']['success']) && $hwOf() === $hwNew, "a fresh token enrols the device once ({$r['status']})");
$logged = (int)db()->query("SELECT COUNT(*) FROM system_logs WHERE firewall_id = {$fwE} AND category = 'enrollment'")->fetchColumn();
T::ok($logged >= 1, 'the enrolment is recorded in the system log');
$r = $enrol($fresh, md5('second-device'));
T::ok($r['status'] === 400 && str_contains((string)($r['json']['message'] ?? ''), 'already been used') && $hwOf() === $hwNew,
      "the same token is refused for a second device, which binds nothing ({$r['status']})");
// Since 3.150.0 each refused redemption is audited agent.enrol_refused with its reason and the source address, never
// the token; a burst from one address with one reason is recorded once a minute.
$refused = function (string $reason) use ($enrolAuditFrom): array {
    $q = db()->prepare("SELECT actor_type, source_ip, firewall_id, message, metadata FROM audit_log
                         WHERE id > ? AND action = 'agent.enrol_refused' AND success = 0 AND source_ip = '198.51.100.30' AND message = ?");
    $q->execute([$enrolAuditFrom, 'Enrolment token refused: ' . $reason]);
    return $q->fetchAll(PDO::FETCH_ASSOC);
};
foreach (['expired' => $fwE, 'unknown' => null, 'used' => $fwE] as $reason => $fwOf) {
    $rows = $refused($reason);
    T::ok(count($rows) === 1 && $rows[0]['actor_type'] === 'anonymous' && (json_decode((string)$rows[0]['metadata'], true)['reason'] ?? '') === $reason
          && ($fwOf === null ? $rows[0]['firewall_id'] === null : (int)$rows[0]['firewall_id'] === $fwOf),
          "a refused redemption ({$reason}) is audited (agent.enrol_refused) with the reason and the source address");
}
$allRefusals = (string)json_encode(db()->query("SELECT * FROM audit_log WHERE action = 'agent.enrol_refused'")->fetchAll(PDO::FETCH_ASSOC));
T::ok(!str_contains($allRefusals, $expired) && !str_contains($allRefusals, $fresh), 'the token itself is never written to the audit log');
$enrol(bin2hex(random_bytes(32)), md5('unknown-2'));
$enrol(bin2hex(random_bytes(32)), md5('unknown-3'));
T::eq(1, count($refused('unknown')), 'repeated refusals from one address within a minute are recorded once (no log flood)');
db()->exec("DELETE FROM audit_log WHERE action = 'agent.enrol_refused' AND source_ip = '198.51.100.30'");

// ===========================================================================
T::group('3. removed and impersonated devices at check-in');

[$fwR, $hwR, $keyR, $secR] = tb_firewall('192.0.2.40', $globex);
$r = tb_checkin($fwR, $hwR, $keyR, $secR);
T::ok($r['status'] === 200 && !empty($r['json']['success']), "precondition: the simulated agent checks in ({$r['status']})");

$r = tb_checkin($fwR, $hwR, $keyR, str_repeat('0', 64));
T::ok($r['status'] === 401 && empty($r['json']['success']), "a check-in signed with the wrong secret is refused ({$r['status']})");
$r = tb_checkin($fwR, $hwR, opnmgr_random_secret(32), $secR);
T::ok($r['status'] === 401, "a check-in carrying another API key is refused ({$r['status']})");
$r = tb_checkin($fwR, md5('impostor'), $keyR, $secR);
T::ok($r['status'] === 403, "a check-in from another hardware id is refused ({$r['status']})");
T::ok(tb_audit('agent.auth.failed', ['firewall_id' => $fwR, 'success' => 0]) >= 3, 'each is audited (agent.auth.failed) against the firewall');

// Revocation is removal: an administrator deletes the firewall (technician and readonly cannot).
$del = fn(array $s) => call_endpoint('api/delete_firewall.php', ['session' => $s, 'post' => ['delete_id' => $fwR, 'csrf' => $CSRF]]);
T::ok($del($tech)['status'] === 403 && $del($ro)['status'] === 403
      && (int)db()->query("SELECT COUNT(*) FROM firewalls WHERE id = {$fwR}")->fetchColumn() === 1, 'technician and readonly cannot remove a firewall');
db()->prepare('DELETE FROM agent_request_nonces WHERE firewall_id = ?')->execute([$fwR]);
db()->prepare('DELETE FROM audit_log WHERE firewall_id = ? AND action = ?')->execute([$fwR, 'agent.auth.failed']);
$r = $del($admin);
T::ok($r['status'] === 200 && (int)db()->query("SELECT COUNT(*) FROM firewalls WHERE id = {$fwR}")->fetchColumn() === 0, "an administrator removes it ({$r['status']})");
T::eq(1, tb_audit('firewall.delete', ['user_id' => $admin['user_id'], 'firewall_id' => $fwR]), 'the removal is audited (firewall.delete) with the administrator');
$lastAudit = (int)db()->query('SELECT COALESCE(MAX(id), 0) FROM audit_log')->fetchColumn();
$r = tb_checkin($fwR, $hwR, $keyR, $secR);
T::ok($r['status'] === 403 && empty($r['json']['success']) && !isset($r['json']['queued_commands']),
      "the removed device's correctly signed check-in is refused and gets nothing ({$r['status']})");
$q = db()->prepare("SELECT COUNT(*) FROM audit_log WHERE id > ? AND action = 'agent.auth.failed' AND success = 0 AND metadata LIKE '%unknown_firewall%'");
$q->execute([$lastAudit]);
T::ok((int)$q->fetchColumn() >= 1, 'and the refusal is audited (agent.auth.failed, reason unknown_firewall)');
$r = tb_checkin(0, $hwR, $keyR, $secR);
T::ok($r['status'] === 401 || $r['status'] === 403, "nor can it find its way back by hardware id ({$r['status']})");

// ===========================================================================
T::group('4. configuration approval: two-person approval for policy deployments');

$matrix = opnmgr_permission_matrix();
T::eq(['admin'], $matrix['template.approve'] ?? null, 'only administrators hold template.approve (readonly and technician cannot approve any deployment)');
T::eq(['admin'], $matrix['template.apply'] ?? null, 'nor template.apply (writing to firewalls)');

$TMP = $work . '/cfg';
@mkdir($TMP, 0700, true);
$home = (string)file_get_contents(TEST_ROOT . '/tests/fixtures/configs/opnsense-26.7-home-sanitized.xml');
foreach ([$fwA] as $id) {
    $path = "{$TMP}/fw{$id}.xml";
    file_put_contents($path, $home);
    db()->prepare("UPDATE firewalls SET platform_os_version = '26.7.8', platform_detection_confidence = 'high', platform_probe = ? WHERE id = ?")
        ->execute([json_encode(['opnsense_config_api' => true]), $id]);
    db()->prepare('INSERT INTO backups (firewall_id, backup_file, description, backup_type, file_size, storage_path, checksum_sha256, validated, uploaded_at, created_at)
                   VALUES (?,?,"test","automated",?,?,?,1,NOW(),NOW())')->execute([$id, basename($path), strlen($home), $path, hash('sha256', $home)]);
}
$set = fn(string $k, string $v) => db()->prepare('INSERT INTO settings (name, value) VALUES (?,?) ON DUPLICATE KEY UPDATE value = VALUES(value)')->execute([$k, $v]);
$set('policy_apply_lab_firewall_ids', (string)$fwA);
$set('policy_manager_source_ips', '192.0.2.5');
$set('policy_max_backup_age_minutes', '60');

$planner = tb_session('admin');
$second = tb_session('admin');
$_SESSION = $planner;
T::ok(policy_two_person_set('all')['ok'] && policy_two_person_mode() === 'all', 'an administrator requires a second person for every change');
T::ok(tb_audit('settings.two_person_approval', ['user_id' => $planner['user_id']]) === 1, 'the setting change is audited');
$tpl = policy_template_create('__tb_' . bin2hex(random_bytes(3)), '', ['variables' => [], 'components' => [
    ['key' => 'svc', 'type' => 'alias', 'name' => 'OPNMGR_TB_SVC', 'alias_type' => 'host', 'content' => ['192.0.2.80']]]]);
$made['templates'][] = $tpl['id'];
policy_revision_publish($tpl['revision_id']);
$d = policy_deployment_create($tpl['revision_id'], [$fwA], 'trust boundaries');
T::ok($d['ok'], 'the planner plans an ordinary change: ' . ($d['error'] ?? ''));
$a = policy_deployment_approve((int)$d['id']);
T::ok(!$a['ok'] && !empty($a['two_person']), 'the planner cannot approve it: ' . ($a['error'] ?? ''));
T::eq('planned', (string)db()->query("SELECT status FROM policy_deployments WHERE id = " . (int)$d['id'])->fetchColumn(), 'it stays planned');
T::eq(1, tb_audit('policy.deployment.approve_refused', ['object_id' => (string)$d['id'], 'user_id' => $planner['user_id'], 'success' => 0]),
      'the refusal is audited with the planner');
$_SESSION = $second;
$a = policy_deployment_approve((int)$d['id']);
T::ok($a['ok'], 'a second administrator approves it: ' . ($a['error'] ?? ''));
$row = db()->query('SELECT status, created_by, approved_by, two_person FROM policy_deployments WHERE id = ' . (int)$d['id'])->fetch(PDO::FETCH_ASSOC);
T::ok(($row['status'] ?? '') === 'approved' && $row['created_by'] === $planner['username'] && $row['approved_by'] === $second['username']
      && (int)$row['two_person'] === 1, 'the deployment records both people and that two-person approval applied');
T::eq(1, tb_audit('policy.deployment.approve', ['object_id' => (string)$d['id'], 'user_id' => $second['user_id']]), 'the approval is audited with the approver');
policy_deployment_cancel((int)$d['id']);
$_SESSION = [];

exit(T::summary());
