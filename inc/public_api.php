<?php
/**
 * Public REST API, version 1 (roadmap api.public, migration 0071, docs/API.md).
 *
 * Read-only. Reached through api/v1/index.php only, with a personal access token in an
 * `Authorization: Bearer` header. Cookies and sessions are never read on these routes, so there is
 * nothing for a cross-site request to ride on.
 *
 * Tokens
 *   opnm_ + 43 characters of base64url (256 random bits). Only SHA-256 of the whole token is stored;
 *   the token is shown once when it is created (profile.php). A token acts as its user: the user's
 *   active flag, role and customer scope are read from the database on every request, so deactivating
 *   the user, changing the role or narrowing the scope applies to the next request. Expired, revoked
 *   and unknown tokens, and tokens of inactive users, all get the same 401.
 *
 * Authorisation
 *   Each route needs the capability the matching page needs (inc/permissions.php) and the token's
 *   `read` scope. Objects outside the user's customer scope (inc/scope.php) answer exactly like
 *   missing ones (404), so ids cannot be probed.
 *
 * Output
 *   Every object is built from an explicit list of fields. Keys, secrets, password hashes, agent
 *   credentials, network addresses, peers and the free-form alert metadata are never selected for
 *   output; papi_scrub() then drops any key whose name says secret and masks any value that looks
 *   like key material (inc/config_secrets.php), as a second line of defence.
 *
 * Limits
 *   Requests per token per minute (setting api_rate_limit_per_minute, default 120) and failed
 *   authentications per source address per minute (PAPI_FAIL_LIMIT), in fixed one-minute windows
 *   (api_rate_limits). Lists take limit (1-200, default 50) and offset.
 *
 * The API answers only when the setting public_api_enabled is 1. It is off on a new installation.
 *
 * @since 3.122.0
 */

require_once __DIR__ . '/audit.php';
require_once __DIR__ . '/permissions.php';
require_once __DIR__ . '/scope.php';
require_once __DIR__ . '/config_secrets.php';

if (!defined('PAPI_TOKEN_PREFIX'))  { define('PAPI_TOKEN_PREFIX', 'opnm_'); }
if (!defined('PAPI_SCOPES'))        { define('PAPI_SCOPES', ['read']); }
if (!defined('PAPI_FAIL_LIMIT'))    { define('PAPI_FAIL_LIMIT', 20); }      // failed authentications per address per minute
if (!defined('PAPI_MAX_TOKENS'))    { define('PAPI_MAX_TOKENS', 25); }      // active tokens per user
if (!defined('PAPI_LIMIT_DEFAULT')) { define('PAPI_LIMIT_DEFAULT', 50); }
if (!defined('PAPI_LIMIT_MAX'))     { define('PAPI_LIMIT_MAX', 200); }
if (!defined('PAPI_OFFSET_MAX'))    { define('PAPI_OFFSET_MAX', 100000); }
if (!defined('PAPI_ALERT_WINDOW'))  { define('PAPI_ALERT_WINDOW', 500); }   // alert_open_incidents() returns at most 500

// ---------------------------------------------------------------------------------------------------------------------
// Settings
// ---------------------------------------------------------------------------------------------------------------------

if (!function_exists('papi_setting')) {
    function papi_setting(string $name): ?string {
        try {
            $s = db()->prepare('SELECT `value` FROM settings WHERE `name` = ?');
            $s->execute([$name]);
            $v = $s->fetchColumn();
            return $v === false || $v === null ? null : (string)$v;
        } catch (Throwable $e) {
            return null;
        }
    }
}

if (!function_exists('papi_enabled')) {
    /** On only when an administrator stored 1. Missing or unreadable = off. */
    function papi_enabled(): bool {
        return papi_setting('public_api_enabled') === '1';
    }
}

if (!function_exists('papi_rate_limit')) {
    /** Requests per token per minute, 10-10000, default 120. */
    function papi_rate_limit(): int {
        $v = papi_setting('api_rate_limit_per_minute');
        if ($v === null || !ctype_digit($v)) {
            return 120;
        }
        return max(10, min(10000, (int)$v));
    }
}

// ---------------------------------------------------------------------------------------------------------------------
// Tokens
// ---------------------------------------------------------------------------------------------------------------------

if (!function_exists('papi_generate_token')) {
    function papi_generate_token(): string {
        return PAPI_TOKEN_PREFIX . rtrim(strtr(base64_encode(random_bytes(32)), '+/', '-_'), '=');
    }
}

if (!function_exists('papi_token_well_formed')) {
    function papi_token_well_formed(string $token): bool {
        return (bool)preg_match('/^' . preg_quote(PAPI_TOKEN_PREFIX, '/') . '[A-Za-z0-9_-]{43}$/D', $token);
    }
}

if (!function_exists('papi_token_hash')) {
    function papi_token_hash(string $token): string {
        return hash('sha256', $token);
    }
}

if (!function_exists('papi_token_create')) {
    /**
     * Create a token for $userId. The caller has already confirmed the user's identity (profile.php asks for the
     * password and, when enrolled, a second-factor code). $expiresDays null = no expiry.
     *
     * @param string[] $scopes
     * @return array{ok:bool, error?:string, id?:int, token?:string, prefix?:string}
     */
    function papi_token_create(int $userId, string $name, ?int $expiresDays, array $scopes = ['read']): array {
        $name = trim(preg_replace('/[\x00-\x1F\x7F]+/u', ' ', $name) ?? '');
        if ($name === '' || mb_strlen($name) > 100) {
            return ['ok' => false, 'error' => 'Give the token a name of 1 to 100 characters.'];
        }
        $scopes = array_values(array_unique(array_map('strval', $scopes)));
        if (!$scopes || array_diff($scopes, PAPI_SCOPES)) {
            return ['ok' => false, 'error' => 'Unknown scope. This version of the API knows only: ' . implode(', ', PAPI_SCOPES) . '.'];
        }
        if ($expiresDays !== null && ($expiresDays < 1 || $expiresDays > 730)) {
            return ['ok' => false, 'error' => 'Expiry must be between 1 and 730 days, or none.'];
        }
        $c = db()->prepare('SELECT COUNT(*) FROM api_tokens WHERE user_id = ? AND revoked_at IS NULL AND (expires_at IS NULL OR expires_at > NOW())');
        $c->execute([$userId]);
        if ((int)$c->fetchColumn() >= PAPI_MAX_TOKENS) {
            return ['ok' => false, 'error' => 'You already have ' . PAPI_MAX_TOKENS . ' active tokens. Revoke one first.'];
        }

        $token  = papi_generate_token();
        $prefix = substr($token, 0, 12);
        $expires = $expiresDays === null ? null : date('Y-m-d H:i:s', time() + $expiresDays * 86400);
        db()->prepare('INSERT INTO api_tokens (user_id, name, token_prefix, token_sha256, scopes, created_by, expires_at) VALUES (?, ?, ?, ?, ?, ?, ?)')
            ->execute([$userId, $name, $prefix, papi_token_hash($token), implode(',', $scopes), (int)($_SESSION['user_id'] ?? $userId) ?: null, $expires]);
        $id = (int)db()->lastInsertId();

        audit_log('api_token.create', [
            'object_type' => 'api_token',
            'object_id'   => (string)$id,
            'message'     => "API access '{$name}' created" . ($expires ? " (expires {$expires})" : ' (no expiry)'),
            'metadata'    => ['owner_user_id' => $userId, 'name' => $name, 'scopes' => $scopes, 'expires_at' => $expires, 'prefix' => $prefix],
        ]);
        return ['ok' => true, 'id' => $id, 'token' => $token, 'prefix' => $prefix];
    }
}

if (!function_exists('papi_token_revoke')) {
    /**
     * Revoke a token. $ownerId set: only that user's token (self-service). $ownerId null: any token (the caller has
     * checked user.manage). Returns false when there is no such active token, including another user's.
     */
    function papi_token_revoke(int $tokenId, ?int $ownerId): bool {
        $sql = 'SELECT id, user_id, name FROM api_tokens WHERE id = ? AND revoked_at IS NULL';
        $params = [$tokenId];
        if ($ownerId !== null) {
            $sql .= ' AND user_id = ?';
            $params[] = $ownerId;
        }
        $s = db()->prepare($sql);
        $s->execute($params);
        $row = $s->fetch(PDO::FETCH_ASSOC);
        if (!$row) {
            return false;
        }
        $u = db()->prepare('UPDATE api_tokens SET revoked_at = NOW(), revoked_by = ? WHERE id = ? AND revoked_at IS NULL');
        $u->execute([isset($_SESSION['user_id']) ? (int)$_SESSION['user_id'] : null, $tokenId]);
        if ($u->rowCount() !== 1) {
            return false;
        }
        audit_log('api_token.revoke', [
            'object_type' => 'api_token',
            'object_id'   => (string)$tokenId,
            'message'     => "API access '{$row['name']}' revoked" . ($ownerId === null ? ' by an administrator' : ''),
            'metadata'    => ['owner_user_id' => (int)$row['user_id'], 'name' => $row['name']],
        ]);
        return true;
    }
}

if (!function_exists('papi_tokens_list')) {
    /**
     * Tokens for display, newest first: one user's ($userId) or everyone's (null; the caller has checked
     * user.manage). Never includes the hash.
     */
    function papi_tokens_list(?int $userId): array {
        $sql = 'SELECT t.id, t.user_id, u.username, t.name, t.token_prefix, t.scopes, t.created_at, t.expires_at,
                       t.last_used_at, t.last_used_ip, t.revoked_at
                  FROM api_tokens t JOIN users u ON u.id = t.user_id';
        $params = [];
        if ($userId !== null) {
            $sql .= ' WHERE t.user_id = ?';
            $params[] = $userId;
        }
        $s = db()->prepare($sql . ' ORDER BY t.revoked_at IS NOT NULL, t.created_at DESC, t.id DESC LIMIT 500');
        $s->execute($params);
        $rows = $s->fetchAll(PDO::FETCH_ASSOC);
        foreach ($rows as &$r) {
            $r['state'] = $r['revoked_at'] !== null ? 'revoked'
                : (($r['expires_at'] !== null && strtotime((string)$r['expires_at']) <= time()) ? 'expired' : 'active');
        }
        unset($r);
        return $rows;
    }
}

// ---------------------------------------------------------------------------------------------------------------------
// Rate limiting
// ---------------------------------------------------------------------------------------------------------------------

if (!function_exists('papi_rate_hit')) {
    /** Count one hit in $bucket's current one-minute window and return the window's total. */
    function papi_rate_hit(string $bucket, ?int $now = null): int {
        $now = $now ?? time();
        $window = intdiv($now, 60) * 60;
        db()->prepare('INSERT INTO api_rate_limits (bucket, window_start, hits) VALUES (?, ?, 1) ON DUPLICATE KEY UPDATE hits = hits + 1')
            ->execute([$bucket, $window]);
        $s = db()->prepare('SELECT hits FROM api_rate_limits WHERE bucket = ? AND window_start = ?');
        $s->execute([$bucket, $window]);
        if (random_int(1, 200) === 1) {
            db()->prepare('DELETE FROM api_rate_limits WHERE window_start < ?')->execute([$window - 3600]);
        }
        return (int)$s->fetchColumn();
    }
}

// ---------------------------------------------------------------------------------------------------------------------
// Authentication
// ---------------------------------------------------------------------------------------------------------------------

if (!function_exists('papi_bearer')) {
    /**
     * The bearer token from the Authorization header.
     * @return array{token?:string, error?:string} error: missing | malformed
     */
    function papi_bearer(array $server): array {
        $h = $server['HTTP_AUTHORIZATION'] ?? $server['REDIRECT_HTTP_AUTHORIZATION'] ?? null;
        if (!is_string($h) || trim($h) === '') {
            return ['error' => 'missing'];
        }
        // The scheme name is case-insensitive (RFC 9110 11.1); the token is not.
        if (strlen($h) > 512 || !preg_match('/^Bearer ([^\s,]+)$/Di', $h, $m) || !papi_token_well_formed($m[1])) {
            return ['error' => 'malformed'];
        }
        return ['token' => $m[1]];
    }
}

if (!function_exists('papi_authenticate')) {
    /**
     * Resolve the request's token to a user, or say why not.
     *
     * @return array{ok:bool, status:int, code?:string, reason?:string, user?:array, token?:array, retry_after?:int}
     */
    function papi_authenticate(array $server): array {
        $ip = substr((string)($server['REMOTE_ADDR'] ?? 'unknown'), 0, 45);
        $fail = function (string $reason, ?array $row = null) use ($ip): array {
            $n = papi_rate_hit('fail:' . $ip);
            if ($n > PAPI_FAIL_LIMIT) {
                return ['ok' => false, 'status' => 429, 'code' => 'rate_limited', 'reason' => $reason, 'retry_after' => 60 - (time() % 60)];
            }
            audit_log('api.auth_failed', [
                'success'     => false,
                'actor_type'  => 'anonymous',
                'user_id'     => null,
                'username'    => null,
                'object_type' => $row ? 'api_token' : null,
                'object_id'   => $row ? (string)$row['id'] : null,
                'message'     => 'Public API request refused: ' . $reason,
                'metadata'    => ['reason' => $reason, 'owner_user_id' => $row ? (int)$row['user_id'] : null],
            ]);
            return ['ok' => false, 'status' => 401, 'code' => 'unauthorized', 'reason' => $reason];
        };

        $b = papi_bearer($server);
        if (isset($b['error'])) {
            return $fail($b['error'] === 'missing' ? 'no bearer token' : 'malformed authorization header');
        }
        $s = db()->prepare('SELECT t.id, t.user_id, t.name, t.token_sha256, t.scopes, t.expires_at, t.revoked_at,
                                   (t.expires_at IS NOT NULL AND t.expires_at <= NOW()) AS expired,
                                   u.username, u.role, u.is_active
                              FROM api_tokens t JOIN users u ON u.id = t.user_id
                             WHERE t.token_sha256 = ?');
        $hash = papi_token_hash($b['token']);
        $s->execute([$hash]);
        $row = $s->fetch(PDO::FETCH_ASSOC);
        if (!$row || !hash_equals((string)$row['token_sha256'], $hash)) {
            return $fail('unknown token');
        }
        if ($row['revoked_at'] !== null) {
            return $fail('revoked token', $row);
        }
        if ((int)$row['expired'] === 1) {
            return $fail('expired token', $row);
        }
        if ((int)$row['is_active'] !== 1) {
            return $fail('token of an inactive user', $row);
        }

        $n = papi_rate_hit('tok:' . (int)$row['id']);
        $limit = papi_rate_limit();
        if ($n > $limit) {
            return ['ok' => false, 'status' => 429, 'code' => 'rate_limited', 'reason' => 'rate limit',
                    'retry_after' => 60 - (time() % 60), 'limit' => $limit, 'remaining' => 0];
        }
        // Last use, at most once a minute per token.
        db()->prepare('UPDATE api_tokens SET last_used_at = NOW(), last_used_ip = ?
                        WHERE id = ? AND (last_used_at IS NULL OR last_used_at < NOW() - INTERVAL 60 SECOND OR last_used_ip <> ?)')
            ->execute([$ip, (int)$row['id'], $ip]);

        return [
            'ok'        => true,
            'status'    => 200,
            'user'      => ['id' => (int)$row['user_id'], 'username' => (string)$row['username'],
                            'role' => in_array($row['role'], OPNMGR_ROLES, true) ? $row['role'] : 'readonly'],
            'token'     => ['id' => (int)$row['id'], 'name' => (string)$row['name'], 'expires_at' => $row['expires_at'],
                            'scopes' => array_values(array_filter(explode(',', (string)$row['scopes'])))],
            'limit'     => $limit,
            'remaining' => max(0, $limit - $n),
        ];
    }
}

// ---------------------------------------------------------------------------------------------------------------------
// Output helpers
// ---------------------------------------------------------------------------------------------------------------------

if (!function_exists('papi_time')) {
    function papi_time($v): ?string {
        if ($v === null || $v === '' || $v === '0000-00-00 00:00:00') {
            return null;
        }
        $t = strtotime((string)$v);
        return $t === false ? null : date('c', $t);
    }
}

if (!function_exists('papi_int')) {
    function papi_int($v): ?int {
        return $v === null || $v === '' ? null : (int)$v;
    }
}

if (!function_exists('papi_scrub')) {
    /**
     * Second line of defence after the field lists: drop any key whose name says it holds a secret, and mask any
     * string that looks like key material, at any depth.
     */
    function papi_scrub($data, int $depth = 0) {
        if (is_string($data)) {
            return config_secret_value($data) ? CONFIG_SECRET_MASK : $data;
        }
        if (!is_array($data) || $depth > 10) {
            return $data;
        }
        $out = [];
        foreach ($data as $k => $v) {
            if (is_string($k) && (config_secret_tag($k) || preg_match('/(hardware_id|ssh_|_key$|^key_|signature|nonce|recovery|session)/i', $k))) {
                continue;
            }
            $out[$k] = papi_scrub($v, $depth + 1);
        }
        return $out;
    }
}

if (!function_exists('papi_paging')) {
    /**
     * limit / offset from the query string.
     * @return array{ok:bool, limit?:int, offset?:int, error?:string}
     */
    function papi_paging(array $get, int $maxOffset = PAPI_OFFSET_MAX): array {
        $limit = $get['limit'] ?? (string)PAPI_LIMIT_DEFAULT;
        $offset = $get['offset'] ?? '0';
        if (!is_string($limit) || !preg_match('/^\d{1,6}$/D', $limit) || (int)$limit < 1 || (int)$limit > PAPI_LIMIT_MAX) {
            return ['ok' => false, 'error' => 'limit must be an integer from 1 to ' . PAPI_LIMIT_MAX];
        }
        if (!is_string($offset) || !preg_match('/^\d{1,7}$/D', $offset) || (int)$offset > $maxOffset) {
            return ['ok' => false, 'error' => 'offset must be an integer from 0 to ' . $maxOffset];
        }
        return ['ok' => true, 'limit' => (int)$limit, 'offset' => (int)$offset];
    }
}

// ---------------------------------------------------------------------------------------------------------------------
// Resources
// ---------------------------------------------------------------------------------------------------------------------

if (!function_exists('papi_firewall_select')) {
    /** Columns read for a firewall. wan_ip/lan_ip feed the health score only and are never output. */
    function papi_firewall_select(): string {
        return 'f.id, f.hostname, f.status, f.customer_id, c.name AS customer_name, f.site_id, s.name AS site_name,
                f.platform_family, f.version, f.current_version, f.available_version, f.updates_available,
                f.reboot_required, f.agent_version, f.last_checkin, f.uptime, f.last_backup_at, f.last_backup_status,
                f.cpu_percent, f.vulns_checked_at, f.agent_flavor, f.wan_ip, f.lan_ip
           FROM firewalls f
           LEFT JOIN customers c ON c.id = f.customer_id
           LEFT JOIN sites s ON s.id = f.site_id';
    }
}

if (!function_exists('papi_firewall_out')) {
    function papi_firewall_out(array $f): array {
        return [
            'id'                 => (int)$f['id'],
            'hostname'           => (string)$f['hostname'],
            'status'             => $f['status'],
            'customer'           => $f['customer_id'] !== null ? ['id' => (int)$f['customer_id'], 'name' => $f['customer_name']] : null,
            'site'               => $f['site_id'] !== null ? ['id' => (int)$f['site_id'], 'name' => $f['site_name']] : null,
            'platform'           => $f['platform_family'],
            'os_version'         => $f['current_version'] ?: $f['version'],
            'available_version'  => $f['available_version'],
            'updates_available'  => $f['updates_available'] === null ? null : (bool)(int)$f['updates_available'],
            'reboot_required'    => (bool)(int)($f['reboot_required'] ?? 0),
            'agent_version'      => $f['agent_version'],
            'last_checkin'       => papi_time($f['last_checkin']),
            'uptime'             => $f['uptime'],
            'last_backup_at'     => papi_time($f['last_backup_at']),
            'last_backup_status' => $f['last_backup_status'],
            'cpu_percent'        => $f['cpu_percent'] === null ? null : (float)$f['cpu_percent'],
        ];
    }
}

if (!function_exists('papi_firewalls_list')) {
    /** @return array{rows:array, total:int} firewalls in the acting user's scope, by hostname */
    function papi_firewalls_list(int $limit, int $offset): array {
        [$w, $p] = scope_sql('f.customer_id');
        $c = db()->prepare("SELECT COUNT(*) FROM firewalls f WHERE {$w}");
        $c->execute($p);
        $s = db()->prepare('SELECT ' . papi_firewall_select() . " WHERE {$w} ORDER BY f.hostname, f.id LIMIT ? OFFSET ?");
        $i = 1;
        foreach ($p as $v) {
            $s->bindValue($i++, $v, PDO::PARAM_INT);
        }
        $s->bindValue($i++, $limit, PDO::PARAM_INT);
        $s->bindValue($i, $offset, PDO::PARAM_INT);
        $s->execute();
        return ['rows' => array_map('papi_firewall_out', $s->fetchAll(PDO::FETCH_ASSOC)), 'total' => (int)$c->fetchColumn()];
    }
}

if (!function_exists('papi_firewall_row')) {
    /**
     * One firewall's row, or null when it does not exist or is outside the acting user's scope - the two are
     * indistinguishable to the caller.
     */
    function papi_firewall_row(int $id): ?array {
        if ($id < 1 || scope_firewall_denied($id)) {
            return null;
        }
        $s = db()->prepare('SELECT ' . papi_firewall_select() . ' WHERE f.id = ?');
        $s->execute([$id]);
        $row = $s->fetch(PDO::FETCH_ASSOC);
        return $row ?: null;
    }
}

if (!function_exists('papi_firewall_health')) {
    function papi_firewall_health(array $f): array {
        require_once __DIR__ . '/health.php';
        require_once __DIR__ . '/firewall_health.php';
        $r = calculateHealthReport($f);
        $breakdown = [];
        foreach (($r['breakdown'] ?? []) as $name => $pair) {
            $breakdown[] = ['component' => (string)$name, 'points' => (int)$pair[0], 'max' => (int)$pair[1]];
        }
        $h = health_for_firewall((int)$f['id']);
        $pick = function (array $rows, array $fields, array $bools = [], array $times = []): array {
            $out = [];
            foreach ($rows as $row) {
                $o = [];
                foreach ($fields as $k) {
                    $v = $row[$k] ?? null;
                    if (in_array($k, $bools, true)) { $v = $v === null ? null : (bool)(int)$v; }
                    elseif (in_array($k, $times, true)) { $v = papi_time($v); }
                    $o[$k] = $v;
                }
                $out[] = $o;
            }
            return $out;
        };
        return [
            'firewall_id'  => (int)$f['id'],
            'score'        => (int)$r['score'],
            'grade'        => (string)$r['grade'],
            'breakdown'    => $breakdown,
            'issues'       => array_values($r['issues'] ?? []),
            'details'      => array_values($r['details'] ?? []),
            'gateways'     => $pick($h['gateways'], ['name', 'interface', 'status', 'latency_ms', 'stddev_ms', 'loss_percent', 'is_default', 'updated_at'], ['is_default'], ['updated_at']),
            'vpn_tunnels'  => $pick($h['vpn'], ['vpn_type', 'name', 'status', 'enabled', 'latest_handshake', 'connected_since', 'rx_bytes', 'tx_bytes', 'updated_at'], ['enabled'], ['updated_at']),
            'carp'         => $pick($h['carp'], ['vhid', 'interface', 'state', 'updated_at'], [], ['updated_at']),
            'services'     => $pick($h['services'], ['name', 'description', 'running', 'enabled', 'updated_at'], ['running', 'enabled'], ['updated_at']),
            'certificates' => $pick($h['certificates'], ['name', 'issuer', 'subject', 'cert_type', 'not_before', 'not_after', 'days_remaining', 'in_use'], ['in_use'], ['not_before', 'not_after']),
        ];
    }
}

if (!function_exists('papi_firewall_vulns')) {
    function papi_firewall_vulns(array $f): array {
        require_once __DIR__ . '/firewall_vulns.php';
        $id = (int)$f['id'];
        $sum = vulns_summary([$id])[$id];
        $packages = [];
        foreach (vulns_for_firewall($id) as $name => $pkg) {
            $issues = [];
            foreach ($pkg['issues'] as $i) {
                $issues[] = [
                    'advisory_id'   => $i['advisory_id'],
                    'description'   => $i['description'],
                    'cves'          => array_values(array_filter(explode(',', (string)$i['cves']))),
                    'url'           => $i['url'],
                    'first_seen_at' => papi_time($i['first_seen_at']),
                ];
            }
            $packages[] = ['package' => (string)$name, 'version' => $pkg['version'], 'issues' => $issues];
        }
        return [
            'firewall_id'     => $id,
            'reported'        => (bool)$sum['reported'],
            'checked_at'      => papi_time($sum['checked_at']),
            'stale'           => (bool)$sum['stale'],
            'not_reported'    => $sum['reported'] ? null : $sum['not_reported'],
            'package_count'   => (int)$sum['packages'],
            'advisory_count'  => (int)$sum['advisories'],
            'cve_count'       => (int)$sum['cves'],
            'packages'        => $packages,
        ];
    }
}

if (!function_exists('papi_alerts')) {
    /**
     * Alert incidents in the acting user's scope, through alert_open_incidents() (inc/alerting.php), which returns at
     * most PAPI_ALERT_WINDOW rows: offset + limit may not pass that window.
     *
     * @return array{ok:bool, error?:string, rows?:array, has_more?:bool}
     */
    function papi_alerts(array $get, int $limit, int $offset): array {
        require_once __DIR__ . '/alerting.php';
        $filters = [];
        if (isset($get['status'])) {
            if (!in_array($get['status'], ['open', 'acknowledged', 'resolved'], true)) {
                return ['ok' => false, 'error' => 'status must be open, acknowledged or resolved'];
            }
            $filters['status'] = $get['status'];
        }
        if (isset($get['severity'])) {
            if (!in_array($get['severity'], ['critical', 'warning', 'info'], true)) {
                return ['ok' => false, 'error' => 'severity must be critical, warning or info'];
            }
            $filters['severity'] = $get['severity'];
        }
        if (isset($get['firewall_id'])) {
            if (!is_string($get['firewall_id']) || !preg_match('/^[1-9]\d{0,9}$/D', $get['firewall_id'])) {
                return ['ok' => false, 'error' => 'firewall_id must be a positive integer'];
            }
            $filters['firewall_id'] = (int)$get['firewall_id'];
        }
        if ($offset + $limit > PAPI_ALERT_WINDOW) {
            return ['ok' => false, 'error' => 'offset + limit may not exceed ' . PAPI_ALERT_WINDOW];
        }
        $all = alert_open_incidents($filters, min(PAPI_ALERT_WINDOW, $offset + $limit + 1));
        $page = array_slice($all, $offset, $limit);
        $rows = [];
        foreach ($page as $i) {
            $rows[] = [
                'id'               => (int)$i['id'],
                'type'             => $i['alert_type'],
                'severity'         => $i['severity'],
                'status'           => $i['status'],
                'title'            => $i['title'],
                'detail'           => $i['detail'],
                'firewall'         => $i['firewall_id'] !== null ? ['id' => (int)$i['firewall_id'], 'hostname' => $i['hostname']] : null,
                'customer'         => $i['customer_id'] !== null ? ['id' => (int)$i['customer_id'], 'name' => $i['customer_name']] : null,
                'site'             => $i['site_id'] !== null ? ['id' => (int)$i['site_id'], 'name' => $i['site_name']] : null,
                'first_seen_at'    => papi_time($i['first_seen_at']),
                'last_seen_at'     => papi_time($i['last_seen_at']),
                'resolved_at'      => papi_time($i['resolved_at']),
                'acknowledged_at'  => papi_time($i['acknowledged_at']),
                'occurrence_count' => papi_int($i['occurrence_count']),
                'suppressed'       => (bool)(int)$i['suppressed'],
            ];
        }
        return ['ok' => true, 'rows' => $rows, 'has_more' => count($all) > $offset + $limit];
    }
}

// ---------------------------------------------------------------------------------------------------------------------
// Router
// ---------------------------------------------------------------------------------------------------------------------

if (!function_exists('papi_routes')) {
    /**
     * Every route: [path template, capability]. GET only. docs/api/openapi.yaml must list exactly these paths
     * (tests/public_api_test.php).
     *
     * @return array<string, ?string>
     */
    function papi_routes(): array {
        return [
            '/me'                              => null,
            '/firewalls'                       => 'firewall.view',
            '/firewalls/{id}'                  => 'firewall.view',
            '/firewalls/{id}/health'           => 'health.view',
            '/firewalls/{id}/vulnerabilities'  => 'firewall.view',
            '/alerts'                          => 'alert.view',
        ];
    }
}

if (!function_exists('papi_request_path')) {
    /** The API path (/firewalls/3) of this request: PATH_INFO, the clean URL under /api/v1, or ?route=. */
    function papi_request_path(array $server, array $get): string {
        $pi = $server['PATH_INFO'] ?? '';
        if (is_string($pi) && $pi !== '') {
            $path = $pi;
        } else {
            $uri = (string)parse_url((string)($server['REQUEST_URI'] ?? ''), PHP_URL_PATH);
            if (preg_match('~^/api/v1(/.*)?$~D', $uri, $m) && !in_array($m[1] ?? '', ['', '/', '/index.php'], true)) {
                $path = $m[1];
            } else {
                $path = is_string($get['route'] ?? null) ? $get['route'] : '/';
            }
        }
        $path = '/' . trim($path, '/');
        return $path;
    }
}

if (!function_exists('papi_match')) {
    /** @return array{0:?string, 1:?int} route template and id, or [null, null] */
    function papi_match(string $path): array {
        if (!str_contains($path, '{') && array_key_exists($path, papi_routes())) {
            return [$path, null];
        }
        if (preg_match('~^/firewalls/([0-9]{1,10})(/health|/vulnerabilities)?$~D', $path, $m)) {
            $id = (int)$m[1];
            return ['/firewalls/{id}' . ($m[2] ?? ''), ($id >= 1 && $id <= 2147483647) ? $id : 0];
        }
        return [null, null];
    }
}

if (!function_exists('papi_error')) {
    /** @return array{0:int, 1:array, 2:array} */
    function papi_error(int $status, string $code, string $message, array $headers = []): array {
        return [$status, $headers, ['error' => ['code' => $code, 'message' => $message]]];
    }
}

if (!function_exists('papi_handle')) {
    /**
     * Answer one request. Returns [status, headers, body]; api/v1/index.php writes them out.
     * The caller has made sure no session is in effect.
     *
     * @return array{0:int, 1:array<string,string>, 2:array}
     */
    function papi_handle(array $server, array $get): array {
        if (!papi_enabled()) {
            return papi_error(503, 'api_disabled', 'The API is turned off on this installation');
        }

        $auth = papi_authenticate($server);
        if (!$auth['ok']) {
            if ($auth['status'] === 429) {
                $h = ['Retry-After' => (string)$auth['retry_after']];
                if (isset($auth['limit'])) {
                    $h['X-RateLimit-Limit'] = (string)$auth['limit'];
                    $h['X-RateLimit-Remaining'] = '0';
                }
                return papi_error(429, 'rate_limited', 'Too many requests', $h);
            }
            $www = in_array($auth['reason'] ?? '', ['no bearer token'], true)
                ? 'Bearer realm="opnmanager"'
                : 'Bearer realm="opnmanager", error="invalid_token"';
            return papi_error(401, 'unauthorized', 'A valid bearer token is required', ['WWW-Authenticate' => $www]);
        }

        // From here on the library code runs as the token's user, with the role and scope the database holds now.
        $_SESSION = ['user_id' => $auth['user']['id'], 'username' => $auth['user']['username'], 'role' => $auth['user']['role']];
        $rl = ['X-RateLimit-Limit' => (string)$auth['limit'], 'X-RateLimit-Remaining' => (string)$auth['remaining']];

        if (($server['REQUEST_METHOD'] ?? 'GET') !== 'GET') {
            return papi_error(405, 'method_not_allowed', 'Only GET is supported', $rl + ['Allow' => 'GET']);
        }
        if (!in_array('read', $auth['token']['scopes'], true)) {
            return papi_error(403, 'insufficient_scope', 'The token does not have the read scope', $rl);
        }

        [$route, $id] = papi_match(papi_request_path($server, $get));
        if ($route === null) {
            return papi_error(404, 'not_found', 'Not found', $rl);
        }
        $cap = papi_routes()[$route];
        if ($cap !== null && !can($cap)) {
            return papi_error(403, 'forbidden', 'Your role does not permit this', $rl);
        }

        try {
            if ($route === '/me') {
                return [200, $rl, ['data' => [
                    'user'         => $auth['user'],
                    'capabilities' => capabilities_for_role($auth['user']['role']),
                    'access'       => ['name' => $auth['token']['name'], 'scopes' => $auth['token']['scopes'],
                                       'expires_at' => papi_time($auth['token']['expires_at'])],
                    'customer_scope' => scope_customer_ids(),
                ]]];
            }
            if ($route === '/firewalls' || $route === '/alerts') {
                $pg = papi_paging($get, $route === '/alerts' ? PAPI_ALERT_WINDOW - 1 : PAPI_OFFSET_MAX);
                if (!$pg['ok']) {
                    return papi_error(400, 'invalid_parameter', $pg['error'], $rl);
                }
                if ($route === '/firewalls') {
                    $res = papi_firewalls_list($pg['limit'], $pg['offset']);
                    $next = $pg['offset'] + $pg['limit'] < $res['total'] ? $pg['offset'] + $pg['limit'] : null;
                    return [200, $rl, ['data' => $res['rows'], 'pagination' => ['limit' => $pg['limit'], 'offset' => $pg['offset'],
                                                                                 'total' => $res['total'], 'next_offset' => $next]]];
                }
                $res = papi_alerts($get, $pg['limit'], $pg['offset']);
                if (!$res['ok']) {
                    return papi_error(400, 'invalid_parameter', $res['error'], $rl);
                }
                return [200, $rl, ['data' => $res['rows'], 'pagination' => ['limit' => $pg['limit'], 'offset' => $pg['offset'],
                    'total' => null, 'next_offset' => $res['has_more'] ? $pg['offset'] + $pg['limit'] : null]]];
            }

            $fw = $id ? papi_firewall_row($id) : null;
            if ($fw === null) {
                return papi_error(404, 'not_found', 'Not found', $rl);
            }
            if ($route === '/firewalls/{id}') {
                return [200, $rl, ['data' => papi_firewall_out($fw)]];
            }
            if ($route === '/firewalls/{id}/health') {
                return [200, $rl, ['data' => papi_firewall_health($fw)]];
            }
            return [200, $rl, ['data' => papi_firewall_vulns($fw)]];
        } catch (Throwable $e) {
            error_log('OPNMGR public API: ' . $e->getMessage());
            return papi_error(500, 'server_error', 'Internal error', $rl);
        }
    }
}
