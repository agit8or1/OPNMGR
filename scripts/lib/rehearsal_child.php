<?php
/**
 * The restored copy's side of scripts/manager_restore_rehearsal.php. Runs in a separate PHP process whose
 * environment points at the disposable database (DB_NAME = opnsense_fw_test*), carries a new instance id, the
 * archive's master key and synthetic values for every other secret. It prints one line __RR__<json> with counts,
 * states and timestamps only, never a secret or a decrypted value.
 *
 *   verify  the instance is paused and cannot dispatch; the master key decrypts the canary (or a stored secret);
 *           roles and customer scopes load; the newest backup row and the restored queue are inspected; the newest
 *           data timestamp is found
 *   render  System backup > Recovery (manager_recovery.php) renders for an administrator of the restored copy
 *
 * @since 3.150.0
 */

declare(strict_types=1);

/** Newest timestamps worth losing, one fixed query each (no identifiers are built at run time). */
const RR_NEWEST_QUERIES = [
    'audit_log' => 'SELECT MAX(occurred_at) FROM audit_log',
    'firewall check-in' => 'SELECT MAX(last_checkin) FROM firewalls',
    'firewall_commands' => 'SELECT MAX(created_at) FROM firewall_commands',
    'backups' => 'SELECT MAX(created_at) FROM backups',
    'alert_history' => 'SELECT MAX(sent_at) FROM alert_history',
    'users' => 'SELECT MAX(created_at) FROM users',
];

function rr_child_main(string $mode): int
{
    $db = (string)getenv('DB_NAME');
    if (!preg_match('/^opnsense_fw_test[A-Za-z0-9_]*$/', $db) || (string)getenv('OPNMGR_REHEARSAL_WORKDIR') === '') {
        echo "\n__RR__" . json_encode(['ok' => false, 'error' => 'the restored copy refuses to run outside a rehearsal database']) . "\n";
        return 1;
    }
    if ($mode === 'render') {
        return rr_child_render();
    }
    require_once dirname(__DIR__, 2) . '/inc/bootstrap_agent.php';
    try {
        $r = rr_child_verify($db);
    } catch (Throwable $e) {
        $r = ['ok' => false, 'error' => get_class($e) . ': ' . $e->getMessage()];
    }
    echo "\n__RR__" . json_encode($r, JSON_UNESCAPED_SLASHES) . "\n";
    return $r['ok'] ? 0 : 1;
}

function rr_child_verify(string $db): array
{
    require_once dirname(__DIR__, 2) . '/inc/manager_recovery.php';
    require_once dirname(__DIR__, 2) . '/inc/scope.php';
    $problems = [];
    $connected = (string)db()->query('SELECT DATABASE()')->fetchColumn();
    if ($connected !== $db) {
        return ['ok' => false, 'error' => "connected to {$connected}, not the rehearsal database"];
    }
    $paused = instance_paused();
    $dispatch = instance_dispatch_allowed('rehearsal');
    if (!$paused || $dispatch['ok']) {
        $problems[] = 'the restored copy is not paused';
    }
    $canary = rr_child_canary();
    if ($canary['state'] === 'fail') {
        $problems[] = 'the archive master key does not decrypt this database';
    }
    $roles = db()->query("SELECT role, COUNT(*) FROM users WHERE is_active = 1 GROUP BY role")->fetchAll(PDO::FETCH_KEY_PAIR);
    if ((int)($roles['admin'] ?? 0) === 0) {
        $problems[] = 'no active administrator in the restored copy';
    }
    $scoped = db()->query('SELECT DISTINCT user_id FROM user_customer_scopes LIMIT 50')->fetchAll(PDO::FETCH_COLUMN);
    $scopesLoaded = 0;
    foreach ($scoped as $uid) {
        $scopesLoaded += is_array(scope_customer_ids((int)$uid)) ? 1 : 0;
    }
    if ($scopesLoaded !== count($scoped)) {
        $problems[] = 'customer scopes did not load for every scoped user';
    }
    $backup = db()->query('SELECT id, firewall_id, created_at, checksum_sha256 IS NOT NULL AS has_checksum, validated FROM backups ORDER BY id DESC LIMIT 1')->fetch(PDO::FETCH_ASSOC);
    $queue = db()->query("SELECT status, COUNT(*) FROM firewall_commands WHERE status IN ('pending', 'sent') GROUP BY status")->fetchAll(PDO::FETCH_KEY_PAIR);
    return [
        'ok' => !$problems, 'error' => implode('; ', $problems), 'paused' => $paused, 'dispatch_refused' => !$dispatch['ok'],
        'canary' => $canary['state'], 'canary_detail' => $canary['detail'],
        'roles' => array_map('intval', $roles), 'scoped_users' => count($scoped), 'scopes_loaded' => $scopesLoaded,
        'customers' => (int)db()->query('SELECT COUNT(*) FROM customers')->fetchColumn(),
        'firewalls' => (int)db()->query('SELECT COUNT(*) FROM firewalls')->fetchColumn(),
        'newest_backup' => $backup ? ['id' => (int)$backup['id'], 'firewall_id' => (int)$backup['firewall_id'], 'created_at' => (string)$backup['created_at'],
            'has_checksum' => (bool)$backup['has_checksum'], 'validated' => (bool)$backup['validated']] : null,
        'queue' => ['pending' => (int)($queue['pending'] ?? 0), 'sent' => (int)($queue['sent'] ?? 0), 'held' => !$dispatch['ok']],
        'newest_data_at' => rr_child_newest(),
        'readiness' => recovery_summary(recovery_readiness())['counts'],
    ];
}

/** The canary, or (for an archive older than the canary) one stored secret, decrypted with the archive's key. */
function rr_child_canary(): array
{
    if (!opnmgr_crypto_available()) {
        return ['state' => 'unknown', 'detail' => 'the archive holds no usable OPNMGR_MASTER_KEY'];
    }
    $c = recovery_canary_check(db(), false);
    if ($c['state'] !== 'unknown') {
        return $c;
    }
    $sample = db()->query("SELECT value FROM settings WHERE value LIKE 'enc:v1:%' LIMIT 1")->fetchColumn();
    if ($sample === false) {
        $sample = db()->query("SELECT agent_api_key FROM firewalls WHERE agent_api_key LIKE 'enc:v1:%' LIMIT 1")->fetchColumn();
    }
    if ($sample === false) {
        return ['state' => 'unknown', 'detail' => 'no canary and no encrypted secret in the archive'];
    }
    return opnmgr_decrypt((string)$sample) !== null
        ? ['state' => 'ok', 'detail' => 'no canary in this archive; a stored secret decrypts with its master key']
        : ['state' => 'fail', 'detail' => 'a stored secret does not decrypt with the archive master key'];
}

/** Newest timestamp across RR_NEWEST_QUERIES, ignoring anything more than a day in the future. */
function rr_child_newest(): ?string
{
    $best = null;
    foreach (RR_NEWEST_QUERIES as $sql) {
        try {
            $v = db()->query($sql)->fetchColumn();
        } catch (Throwable $e) {
            continue;
        }
        $t = $v ? strtotime((string)$v) : false;
        if ($t !== false && $t <= time() + 86400 && ($best === null || $t > $best)) {
            $best = $t;
        }
    }
    return $best === null ? null : date('Y-m-d H:i:s', $best);
}

/** Render manager_recovery.php as an administrator of the restored copy. */
function rr_child_render(): int
{
    $root = dirname(__DIR__, 2);
    require_once $root . '/inc/bootstrap_agent.php';
    $admin = db()->query("SELECT id, username, session_version FROM users WHERE role = 'admin' AND is_active = 1
                               ORDER BY (totp_secret IS NULL OR totp_secret = '') ASC, id LIMIT 1")->fetch(PDO::FETCH_ASSOC);
    if (!$admin) {
        echo "\n__RR__" . json_encode(['ok' => false, 'error' => 'no administrator to render the page as']) . "\n";
        return 1;
    }
    $_SERVER = array_merge($_SERVER, ['REQUEST_METHOD' => 'GET', 'REQUEST_URI' => '/manager_recovery.php', 'SCRIPT_NAME' => '/manager_recovery.php',
        'PHP_SELF' => '/manager_recovery.php', 'HTTP_HOST' => 'rehearsal.invalid', 'SERVER_NAME' => 'rehearsal.invalid', 'HTTPS' => 'on', 'REMOTE_ADDR' => '127.0.0.1']);
    session_save_path((string)getenv('OPNMGR_REHEARSAL_WORKDIR'));
    session_id('rehearsal' . bin2hex(random_bytes(12)));
    @session_start();
    $now = time();
    $_SESSION = ['user_id' => (int)$admin['id'], 'username' => (string)$admin['username'], 'role' => 'admin', 'session_version' => (int)($admin['session_version'] ?? 0),
        'twofa_verified' => true, 'login_time' => $now, 'last_activity' => $now, 'last_regenerated' => $now, 'created_at' => $now, 'initiated' => true,
        'user_agent' => '', 'csrf_token' => bin2hex(random_bytes(16))];
    register_shutdown_function(static function (): void {
        $body = '';
        while (ob_get_level() > 0) {
            $body = (string)ob_get_clean() . $body;
        }
        $status = http_response_code();
        $status = is_int($status) && $status > 0 ? $status : 200;
        $ok = $status === 200 && str_contains($body, 'Recovery readiness') && str_contains($body, 'This instance is paused');
        echo "\n__RR__" . json_encode(['ok' => $ok, 'status' => $status, 'bytes' => strlen($body), 'paused_banner' => str_contains($body, 'This instance is paused'),
            'error' => $ok ? '' : 'the page did not render as expected (HTTP ' . $status . ($status === 302 ? ': redirected; an administrator without a second factor is sent to enrolment first' : '') . ')']) . "\n";
    });
    ob_start();
    require $root . '/manager_recovery.php';
    return 0;
}
