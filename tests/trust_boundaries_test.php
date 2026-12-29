<?php
/**
 * Trust boundaries, end to end, with simulated agents and synthetic organisations (staff roles only).
 *
 * One suite that walks every boundary between a person, the manager and a managed firewall, through the real
 * endpoints, and checks the audit trail each one leaves:
 *
 *   1. Remote actions by role: readonly is refused everything; a technician may queue LOW/MEDIUM actions only on
 *      firewalls in its customer scope; agent updates, reboots and firewall deletion are administrator-only.
 *   2. Enrolment tokens: an expired, unknown or already used token enrols nothing; a fresh one enrols once.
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

if (strpos((string)db()->query('SELECT DATABASE()')->fetchColumn(), 'opnsense_fw_test') !== 0) {
    fwrite(STDERR, "Refusing: not connected to a test database\n");
    exit(2);
}

$made = ['fw' => [], 'users' => [], 'customers' => [], 'tokens' => [], 'templates' => []];
$saved = db()->query("SELECT name, value FROM settings WHERE name IN ('policy_apply_lab_firewall_ids','policy_manager_source_ips','policy_max_backup_age_minutes','policy_two_person')")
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
        foreach (['agent_request_nonces', 'firewall_commands', 'audit_log', 'firewall_agents', 'system_logs', 'backups', 'enrollment_tokens',
                  'policy_deployment_targets', 'policy_firewall_locks', 'policy_firewall_state'] as $t) {
            try { db()->prepare("DELETE FROM {$t} WHERE firewall_id = ?")->execute([$id]); } catch (Throwable $e) {}
        }
        db()->prepare('DELETE FROM firewalls WHERE id = ?')->execute([$id]);
    }
    foreach ($made['tokens'] as $t) { db()->prepare('DELETE FROM enrollment_tokens WHERE token = ?')->execute([$t]); }
    foreach ($made['users'] as $u) {
        db()->prepare('DELETE FROM user_customer_scopes WHERE user_id = ?')->execute([$u]);
        db()->prepare('DELETE FROM audit_log WHERE user_id = ?')->execute([$u]);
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

// Agent updates (run as root on the firewall) and reboots are administrator-only.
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

$upd = fn(array $s, int $fw) => call_endpoint('api/trigger_agent_update.php', ['session' => $s, 'body' => json_encode(['firewall_id' => $fw, 'csrf' => $CSRF])]);
foreach ([[$ro, 'readonly'], [$tech, 'technician']] as [$s, $label]) {
    $before = $cmds($fwA);
    $r = $upd($s, $fwA);
    T::ok($r['status'] === 403 && $cmds($fwA) === $before, "{$label}: an agent update is refused, nothing queued ({$r['status']})");
}
$r = $upd($admin, $fwA);
$row = db()->query("SELECT action, status FROM firewall_commands WHERE firewall_id = {$fwA} ORDER BY id DESC LIMIT 1")->fetch(PDO::FETCH_ASSOC);
T::ok($r['status'] === 200 && ($row['action'] ?? '') === 'agent_update' && ($row['status'] ?? '') === 'pending',
      "admin: the verified agent update is queued ({$r['status']}) " . substr($r['body'], 0, 160));
T::ok(tb_audit('command.action', ['user_id' => $admin['user_id'], 'firewall_id' => $fwA]) >= 1, 'and audited (command.action) with the administrator');
// Documented, not a pass: requireAdmin() refusals (trigger_agent_update, reboot, delete) write no authz.denied row; only
// require_permission() refusals do.
T::eq(0, tb_audit('authz.denied', ['user_id' => $tech['user_id'], 'object_type' => 'agent_update']), 'documented: an administrator-only refusal leaves no authz.denied row');

$rb = fn(array $s, int $fw) => call_endpoint('api/reboot_firewall.php', ['session' => $s, 'body' => json_encode(['firewall_id' => $fw, 'csrf' => $CSRF])]);
$before = $cmds($fwB);
T::ok($rb($ro, $fwB)['status'] === 403 && $rb($tech, $fwB)['status'] === 403 && $cmds($fwB) === $before, 'readonly and technician: a reboot is refused');
$r = $rb($admin, $fwB);
T::ok($r['status'] === 200 && $cmds($fwB) === $before + 1, "admin: a reboot is queued ({$r['status']})");
T::ok(tb_audit('command.action', ['user_id' => $admin['user_id'], 'firewall_id' => $fwB]) >= 1, 'and audited');

// ===========================================================================
T::group('2. enrolment tokens');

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
// Documented, not a pass: refused redemptions (expired, unknown, reused) answer the caller but write no audit row.
T::eq(0, (int)db()->query("SELECT COUNT(*) FROM audit_log WHERE firewall_id = {$fwE} AND action LIKE 'agent.enroll%'")->fetchColumn(),
      'documented: refused token redemptions leave no audit_log row');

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
