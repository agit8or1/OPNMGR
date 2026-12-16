<?php
/**
 * Shared fixtures for the tests/api_*_test.php suites (coverage of api/ endpoints, 2026-12-15).
 *
 * Every fixture is recorded and removed again by api_fx_cleanup(), which each suite registers as a shutdown
 * function. Users are real rows in `users` with a real session shape, firewalls are real rows with encrypted agent
 * credentials, and agent requests are signed exactly as the agent signs them (inc/agent_auth.php). Nothing in the
 * code under test is replaced: external programs are only ever stand-ins found first on PATH.
 *
 * Fixtures use documentation addresses (RFC 5737) and example.com names only.
 */

require_once __DIR__ . '/../bootstrap.php';
require_once TEST_ROOT . '/inc/bootstrap_agent.php';
require_once TEST_ROOT . '/inc/crypto.php';
require_once TEST_ROOT . '/inc/scope.php';

if (strpos((string)db()->query('SELECT DATABASE()')->fetchColumn(), 'opnsense_fw_test') !== 0) {
    fwrite(STDERR, "Refusing: not connected to a test database\n");
    exit(2);
}

const API_FX_PW = 'api-coverage horse battery 41';
const API_FX_CSRF = 'c0ffee0000000000000000000000000000000000000000000000000000c0ffee';

// Shared fixture registry: users, customers, firewalls, settings, dirs and SQL to undo, each a list.
$GLOBALS['API_FX'] = ['users' => [], 'customers' => [], 'firewalls' => [], 'settings' => [], 'dirs' => [], 'sql' => []];

function api_fx_tag(): string {
    static $tag = null;
    return $tag ??= '__apicov_' . bin2hex(random_bytes(3));
}

/** A signed-in session for a new user of the given role (an administrator is MFA-enrolled, as production requires). */
function api_fx_user(string $role): array {
    $name = api_fx_tag() . '_' . $role . '_' . bin2hex(random_bytes(2));
    db()->prepare('INSERT INTO users (username, password, role, is_active, totp_secret, session_version) VALUES (?, ?, ?, 1, ?, 0)')
        ->execute([$name, password_hash(API_FX_PW, PASSWORD_DEFAULT), $role, $role === 'admin' ? 'JBSWY3DPEHPK3PXP' : null]);
    $id = (int)db()->lastInsertId();
    $GLOBALS['API_FX']['users'][] = $id;
    return ['user_id' => $id, 'username' => $name, 'role' => $role, 'session_version' => 0, 'twofa_verified' => true,
            'login_time' => time(), 'last_activity' => time(), 'last_regenerated' => time(), 'csrf_token' => API_FX_CSRF,
            'created_at' => time(), 'initiated' => true, 'user_agent' => ''];
}

function api_fx_customer(string $label): int {
    db()->prepare('INSERT INTO customers (name) VALUES (?)')->execute([api_fx_tag() . '_' . $label]);
    return $GLOBALS['API_FX']['customers'][] = (int)db()->lastInsertId();
}

/**
 * A firewall with agent credentials the way enrolment leaves them (key confirmed, signing secret provisioned).
 *
 * @return array{id:int, hardware_id:string, api_key:string, api_secret:string, hostname:string}
 */
function api_fx_firewall(string $label, ?int $customerId = null, array $cols = []): array {
    $hw = md5('apicov-' . $label . random_bytes(8));
    $key = opnmgr_random_secret(32);
    $secret = opnmgr_random_secret(32);
    $host = api_fx_tag() . '-' . $label . '.example.com';
    db()->prepare('INSERT INTO firewalls (hostname, hardware_id, ip_address, agent_api_key, agent_api_secret, api_key_confirmed,
                   api_key_issued_at, agent_signing_supported, status, customer_id, platform_family, platform_verified_at, last_checkin)
                   VALUES (?, ?, "198.51.100.20", ?, ?, 1, NOW(), 1, "online", ?, "opnsense", NOW(), NOW())')
        ->execute([$host, $hw, opnmgr_encrypt($key), opnmgr_encrypt($secret), $customerId]);
    $id = (int)db()->lastInsertId();
    $GLOBALS['API_FX']['firewalls'][] = $id;
    foreach ($cols as $c => $v) {
        db()->prepare("UPDATE firewalls SET `{$c}` = ? WHERE id = ?")->execute([$v, $id]);
    }
    return ['id' => $id, 'hardware_id' => $hw, 'api_key' => $key, 'api_secret' => $secret, 'hostname' => $host];
}

/** Change a setting for the duration of the suite; the old value comes back at cleanup. */
function api_fx_setting(string $name, ?string $value): void {
    if (!array_key_exists($name, $GLOBALS['API_FX']['settings'])) {
        $s = db()->prepare('SELECT value FROM settings WHERE name = ?');
        $s->execute([$name]);
        $v = $s->fetchColumn();
        $GLOBALS['API_FX']['settings'][$name] = $v === false ? null : (string)$v;
    }
    if ($value === null) {
        db()->prepare('DELETE FROM settings WHERE name = ?')->execute([$name]);
    } else {
        db()->prepare('INSERT INTO settings (name, value) VALUES (?, ?) ON DUPLICATE KEY UPDATE value = VALUES(value)')->execute([$name, $value]);
    }
}

/** Extra cleanup statement, run before the firewalls are removed (child rows without ON DELETE CASCADE). */
function api_fx_on_cleanup(string $sql, array $params = []): void {
    $GLOBALS['API_FX']['sql'][] = [$sql, $params];
}

/** A private temporary directory, removed at cleanup. */
function api_fx_tmpdir(string $label): string {
    $d = sys_get_temp_dir() . '/apicov-' . $label . '-' . bin2hex(random_bytes(4));
    mkdir($d, 0700, true);
    return $GLOBALS['API_FX']['dirs'][] = $d;
}

/**
 * A directory of stand-in programs to put first on PATH. Each stub is a shell script; every call appends its name,
 * arguments and (for sshpass) whether SSHPASS was set to calls.log in the directory.
 *
 * @param array<string,string> $stubs name => shell body (runs after the call is logged)
 */
function api_fx_stub_bin(array $stubs): string {
    $dir = api_fx_tmpdir('bin');
    foreach ($stubs as $name => $body) {
        file_put_contents("$dir/$name", "#!/bin/sh\n"
            . 'printf "%s" ' . escapeshellarg($name) . ' >> ' . escapeshellarg("$dir/calls.log") . "\n"
            . 'for a in "$@"; do printf " [%s]" "$a" >> ' . escapeshellarg("$dir/calls.log") . "; done\n"
            . 'if [ -n "${SSHPASS:-}" ]; then printf " SSHPASS=set" >> ' . escapeshellarg("$dir/calls.log") . "; fi\n"
            . 'printf "\n" >> ' . escapeshellarg("$dir/calls.log") . "\n"
            . $body . "\n");
        chmod("$dir/$name", 0755);
    }
    return $dir;
}

function api_fx_calls(string $binDir): string {
    return is_file("$binDir/calls.log") ? (string)file_get_contents("$binDir/calls.log") : '';
}

function api_fx_cleanup(): void {
    $fx = $GLOBALS['API_FX'];
    $del = function (string $sql, array $ids) { foreach ($ids as $id) { try { db()->prepare($sql)->execute([$id]); } catch (Throwable $e) {} } };
    foreach ($fx['sql'] as [$sql, $params]) {
        try { db()->prepare($sql)->execute($params); } catch (Throwable $e) {}
    }
    foreach (['firewall_speedtest', 'firewall_agent_pings', 'firewall_latency', 'updater_commands', 'request_queue', 'firewall_commands',
              'agent_request_nonces', 'firewall_agents', 'system_logs', 'backups', 'agent_commands', 'firewall_tags', 'ssh_access_sessions'] as $t) {
        $del("DELETE FROM {$t} WHERE firewall_id = ?", $fx['firewalls']);
    }
    $del('DELETE FROM firewalls WHERE id = ?', $fx['firewalls']);
    $del('DELETE FROM user_customer_scopes WHERE user_id = ?', $fx['users']);
    $del('DELETE FROM users WHERE id = ?', $fx['users']);
    $del('DELETE FROM customers WHERE id = ?', $fx['customers']);
    foreach ($fx['settings'] as $name => $old) {
        if ($old === null) {
            db()->prepare('DELETE FROM settings WHERE name = ?')->execute([$name]);
        } else {
            db()->prepare('INSERT INTO settings (name, value) VALUES (?, ?) ON DUPLICATE KEY UPDATE value = VALUES(value)')->execute([$name, $old]);
        }
    }
    foreach ($fx['dirs'] as $d) {
        if (str_starts_with($d, sys_get_temp_dir() . '/apicov-')) {
            exec('rm -rf ' . escapeshellarg($d));
        }
    }
}
register_shutdown_function('api_fx_cleanup');

/**
 * A browser request as a signed-in user. The CSRF token goes in every place an endpoint looks for it unless
 * $o['csrf'] says otherwise (false: none at all; a string: that value).
 *
 * @param array $o method, get, post, json (array body), body (raw), headers, csrf, session (null for anonymous)
 */
function api_req(string $script, ?array $session, array $o = []): array {
    $method = $o['method'] ?? (isset($o['post']) || isset($o['json']) || isset($o['body']) ? 'POST' : 'GET');
    $csrf = array_key_exists('csrf', $o) ? $o['csrf'] : API_FX_CSRF;
    $headers = ($o['headers'] ?? []) + ['Accept' => 'application/json'];
    $post = $o['post'] ?? [];
    $body = $o['body'] ?? '';
    if ($csrf !== false) {
        $headers += ['X-CSRF-Token' => $csrf];
        if ($method === 'POST') {
            $post += ['csrf' => $csrf, 'csrf_token' => $csrf];
        }
    }
    if (isset($o['json'])) {
        $json = $o['json'];
        if ($csrf !== false && !array_key_exists('csrf', $json)) {
            $json['csrf'] = $csrf;
        }
        $body = json_encode($json);
        $headers += ['Content-Type' => 'application/json'];
    }
    return call_endpoint($script, ['method' => $method, 'session' => $session, 'get' => $o['get'] ?? [],
        'post' => $post, 'body' => $body, 'headers' => $headers]);
}

/**
 * An agent request signed with the firewall's secret, as the agent sends it: HMAC over method, path, timestamp,
 * nonce and the body hash; the API key in the X-OPNMGR-API-Key header.
 *
 * @param array $o method (POST), json (body array, merged with identity), get (query), sign (false: unsigned),
 *                 secret (sign with this instead), api_key (send this instead), ts, nonce, identity (false: omit)
 */
function api_agent_req(string $script, array $fw, array $o = []): array {
    $method = $o['method'] ?? 'POST';
    $identity = ($o['identity'] ?? true) ? ['firewall_id' => $fw['id'], 'hardware_id' => $fw['hardware_id']] : [];
    $get = $o['get'] ?? [];
    $body = '';
    if ($method === 'GET') {
        $get = $get + $identity;
    } elseif (array_key_exists('raw', $o)) {
        $body = (string)$o['raw'];
    } else {
        $body = json_encode(($o['json'] ?? []) + $identity);
    }
    $headers = ['X-OPNMGR-API-Key' => $o['api_key'] ?? $fw['api_key'], 'Content-Type' => 'application/json'];
    if ($o['sign'] ?? true) {
        $ts = (string)($o['ts'] ?? time());
        $nonce = $o['nonce'] ?? bin2hex(random_bytes(12));
        $path = '/' . ltrim($script, '/');
        $sig = hash_hmac('sha256', implode("\n", [$method, $path, $ts, $nonce, hash('sha256', $body)]), $o['secret'] ?? $fw['api_secret']);
        $headers += ['X-OPNMGR-Timestamp' => $ts, 'X-OPNMGR-Nonce' => $nonce, 'X-OPNMGR-Signature' => $sig];
    }
    return call_endpoint($script, ['method' => $method, 'get' => $get, 'body' => $body, 'headers' => $headers,
        'remote_addr' => $o['remote_addr'] ?? '198.51.100.20']);
}

/** The reason inc/agent_auth.php recorded for the latest rejection of this firewall, or null. */
function api_last_agent_auth_reason(int $firewallId, int $afterAuditId): ?string {
    $s = db()->prepare("SELECT metadata FROM audit_log WHERE action = 'agent.auth.failed' AND firewall_id = ? AND id > ? ORDER BY id DESC LIMIT 1");
    $s->execute([$firewallId, $afterAuditId]);
    $m = $s->fetchColumn();
    return $m === false ? null : (json_decode((string)$m, true)['reason'] ?? null);
}

function api_max_audit_id(): int {
    return (int)db()->query('SELECT COALESCE(MAX(id), 0) FROM audit_log')->fetchColumn();
}

/** True when a response body carries none of the given secrets. */
function api_leaks_none(string $body, array $secrets): bool {
    foreach ($secrets as $s) {
        if ($s !== '' && str_contains($body, $s)) {
            return false;
        }
    }
    return true;
}
