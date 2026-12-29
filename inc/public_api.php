<?php
/**
 * Public REST API, version 1 (roadmap api.public, migrations 0071 and 0074, docs/API.md).
 *
 * Reached through api/v1/index.php only, with a personal access token in an `Authorization: Bearer`
 * header. Cookies and sessions are never read on these routes, so there is nothing for a cross-site
 * request to ride on, and no CSRF token is needed.
 *
 * Tokens
 *   opnm_ + 43 characters of base64url (256 random bits). Only SHA-256 of the whole token is stored;
 *   the token is shown once when it is created (profile.php). A token acts as its user: the user's
 *   active flag, role and customer scope are read from the database on every request, so deactivating
 *   the user, changing the role or narrowing the scope applies to the next request. Expired, revoked
 *   and unknown tokens, and tokens of inactive users, all get the same 401. A password change or a
 *   deactivation revokes every token of the account (papi_tokens_revoke_for_user()).
 *
 * Authorisation
 *   Each route needs the capability the matching page or endpoint needs (inc/permissions.php) and a
 *   token scope: `read` for GET, `write` for POST. A write token only adds what the user's role already
 *   allows; a read-only user's write token can write nothing. Objects outside the user's customer
 *   scope (inc/scope.php) answer exactly like missing ones (404), so ids cannot be probed.
 *
 * Writes (since 3.122.0, roadmap api.public)
 *   POST only, `Content-Type: application/json`, a JSON object of at most PAPI_BODY_MAX bytes. Each is
 *   checked in this order: token write scope, route capability, write rate limit, media type and size,
 *   body, the object and the user's customer scope, the action's own capability (an agent action's
 *   risk), then the optional `Idempotency-Key`. A replay is answered only after every check has passed
 *   again, so a role or scope change is never bypassed by replaying. Every write request after
 *   authentication is audited as api.write (except rate-limit refusals), in addition to the entry the
 *   underlying operation writes. Agent actions go through queue_firewall_command() only, never an
 *   internal action (agent_action_is_internal()) or raw shell, and nothing here changes firewall policy.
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
 *   (api_rate_limits); writes also per token per minute (api_write_rate_limit_per_minute, default 30).
 *   Lists take limit (1-200, default 50) and offset (0-100000), and report the total.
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
if (!defined('PAPI_SCOPES'))        { define('PAPI_SCOPES', ['read', 'write']); }
if (!defined('PAPI_BODY_MAX'))      { define('PAPI_BODY_MAX', 8192); }      // bytes of a write's JSON body
if (!defined('PAPI_IDEM_HOURS'))    { define('PAPI_IDEM_HOURS', 24); }      // how long an Idempotency-Key is remembered
// Catalogue actions the API does not queue although they are not internal: retrieve_config is only the catalogue's name
// for a backup, which POST /firewalls/{id}/backups queues properly.
if (!defined('PAPI_ACTIONS_EXCLUDED')) { define('PAPI_ACTIONS_EXCLUDED', ['retrieve_config']); }
if (!defined('PAPI_FAIL_LIMIT'))    { define('PAPI_FAIL_LIMIT', 20); }      // failed authentications per address per minute
if (!defined('PAPI_MAX_TOKENS'))    { define('PAPI_MAX_TOKENS', 25); }      // active tokens per user
if (!defined('PAPI_LIMIT_DEFAULT')) { define('PAPI_LIMIT_DEFAULT', 50); }
if (!defined('PAPI_LIMIT_MAX'))     { define('PAPI_LIMIT_MAX', 200); }
if (!defined('PAPI_OFFSET_MAX'))    { define('PAPI_OFFSET_MAX', 100000); }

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

if (!function_exists('papi_write_rate_limit')) {
    /** Writes per token per minute, 1-1000, default 30. Counted in addition to papi_rate_limit(). */
    function papi_write_rate_limit(): int {
        $v = papi_setting('api_write_rate_limit_per_minute');
        if ($v === null || !ctype_digit($v)) {
            return 30;
        }
        return max(1, min(1000, (int)$v));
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
        if (!in_array('read', $scopes, true)) {
            return ['ok' => false, 'error' => 'A token is either read or read and write: write needs read.'];
        }
        $scopes = array_values(array_intersect(PAPI_SCOPES, $scopes));   // stored in a fixed order: read or read,write
        if ($expiresDays !== null && ($expiresDays < 1 || $expiresDays > 730)) {
            return ['ok' => false, 'error' => 'Expiry must be between 1 and 730 days, or none.'];
        }
        // Staff only (3.150.0): a retired or unknown-role account never gets API access.
        $r = db()->prepare('SELECT role FROM users WHERE id = ?');
        $r->execute([$userId]);
        if (!opnmgr_is_staff_role($r->fetchColumn())) {
            return ['ok' => false, 'error' => 'API tokens are for staff accounts only.'];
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

if (!function_exists('papi_tokens_revoke_for_user')) {
    /**
     * Revoke every active token of a user, for good: called when the password changes (own change or an administrator's
     * reset) and when the account is deactivated (users.php, profile.php). Reactivating the account does not bring them
     * back. Returns how many were revoked; the revocation is audited once, with the count.
     */
    function papi_tokens_revoke_for_user(int $userId, string $reason): int {
        try {
            $u = db()->prepare('UPDATE api_tokens SET revoked_at = NOW(), revoked_by = ? WHERE user_id = ? AND revoked_at IS NULL');
            $u->execute([isset($_SESSION['user_id']) ? (int)$_SESSION['user_id'] : null, $userId]);
            $n = $u->rowCount();
        } catch (Throwable $e) {
            // Before migration 0071 there is no api_tokens table and so nothing to revoke.
            error_log('OPNMGR: could not revoke API tokens of user ' . $userId . ': ' . $e->getMessage());
            return 0;
        }
        if ($n > 0) {
            audit_log('api_token.revoke_all', [
                'object_type' => 'user',
                'object_id'   => (string)$userId,
                'message'     => "{$n} API token(s) revoked: {$reason}",
                'metadata'    => ['owner_user_id' => $userId, 'count' => $n, 'reason' => $reason],
            ]);
        }
        return $n;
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
     * @return array{ok:bool, status:int, code?:string, reason?:string, user?:array, token?:array, retry_after?:int, limit?:int, remaining?:int}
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
        // Staff only (3.150.0): a token of a retired ('customer') or unknown-role account is refused, never mapped to a
        // role. Migration 0092 also revoked every such token.
        if (!opnmgr_is_staff_role($row['role'])) {
            opnmgr_audit_retired_identity((int)$row['user_id'], (string)$row['username'], 'API token', (string)$row['role']);
            return $fail('token of a non-staff account', $row);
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
                            'role' => (string)$row['role']],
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
        $byPkg = vulns_for_firewall($id);
        $ids = [];
        foreach ($byPkg as $pkg) { foreach ($pkg['issues'] as $i) { foreach (array_filter(explode(',', (string)$i['cves'])) as $c) { $ids[] = $c; } } }
        $intel = cve_intel_lookup($ids);
        foreach ($byPkg as $name => $pkg) {
            $issues = [];
            foreach ($pkg['issues'] as $i) {
                $cves = array_values(array_filter(explode(',', (string)$i['cves'])));
                $issues[] = [
                    'advisory_id'   => $i['advisory_id'],
                    'description'   => $i['description'],
                    'cves'          => $cves,
                    // 3.131.0: CISA KEV membership and FIRST EPSS per CVE (null when there is no data for it).
                    'exploitation'  => array_map(fn($c) => [
                        'cve'              => $c,
                        'known_exploited'  => $intel[$c]['kev'] !== null,
                        'kev_date_added'   => $intel[$c]['kev']['date_added'] ?? null,
                        'kev_ransomware'   => isset($intel[$c]['kev']) ? (int)$intel[$c]['kev']['ransomware'] === 1 : null,
                        'epss'             => $intel[$c]['epss'],
                        'epss_percentile'  => $intel[$c]['percentile'],
                    ], $cves),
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
            'known_exploited_count' => (int)$sum['kev'],
            'max_epss'        => $sum['max_epss'],
            'packages'        => $packages,
        ];
    }
}

if (!function_exists('papi_id_filter')) {
    /**
     * An optional positive-integer query filter.
     * @return array{ok:bool, value?:?int, error?:string}
     */
    function papi_id_filter(array $get, string $name): array {
        if (!array_key_exists($name, $get)) {
            return ['ok' => true, 'value' => null];
        }
        if (!is_string($get[$name]) || !preg_match('/^[1-9]\d{0,9}$/D', $get[$name]) || (int)$get[$name] > 2147483647) {
            return ['ok' => false, 'error' => "{$name} must be a positive integer"];
        }
        return ['ok' => true, 'value' => (int)$get[$name]];
    }
}

if (!function_exists('papi_page_query')) {
    /**
     * Run a scoped list query with LIMIT/OFFSET bound as integers, and its COUNT(*).
     *
     * @param string $from   "FROM ... WHERE ..." shared by both statements
     * @param array  $params values for the placeholders in $from
     * @return array{rows:array, total:int}
     */
    function papi_page_query(string $select, string $from, string $orderBy, array $params, int $limit, int $offset): array {
        $c = db()->prepare("SELECT COUNT(*) {$from}");
        $c->execute($params);
        $s = db()->prepare("SELECT {$select} {$from} ORDER BY {$orderBy} LIMIT ? OFFSET ?");
        $i = 1;
        foreach ($params as $v) {
            $s->bindValue($i++, $v, is_int($v) ? PDO::PARAM_INT : PDO::PARAM_STR);
        }
        $s->bindValue($i++, $limit, PDO::PARAM_INT);
        $s->bindValue($i, $offset, PDO::PARAM_INT);
        $s->execute();
        return ['rows' => $s->fetchAll(PDO::FETCH_ASSOC), 'total' => (int)$c->fetchColumn()];
    }
}

if (!function_exists('papi_list_response')) {
    /** @return array{0:int, 1:array, 2:array} */
    function papi_list_response(array $rows, int $total, array $pg, array $headers): array {
        $next = $pg['offset'] + $pg['limit'] < $total ? $pg['offset'] + $pg['limit'] : null;
        return [200, $headers, ['data' => $rows, 'pagination' => ['limit' => $pg['limit'], 'offset' => $pg['offset'],
                                                                  'total' => $total, 'next_offset' => $next]]];
    }
}

if (!function_exists('papi_scope_denied')) {
    /** Audit an out-of-scope id the way scope_firewall_denied() does, for objects that are not firewalls. */
    function papi_scope_denied(string $objectType, int $id, ?int $customerId = null): void {
        audit_log('authz.scope_denied', [
            'success'     => false,
            'object_type' => $objectType,
            'object_id'   => (string)$id,
            'customer_id' => $customerId,
            'message'     => ucfirst($objectType) . ' outside the user\'s customer scope (public API)',
        ]);
    }
}

// --- alerts ----------------------------------------------------------------------------------------------------------

if (!function_exists('papi_alert_out')) {
    function papi_alert_out(array $i): array {
        return [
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
            'acknowledged_by'  => $i['acknowledged_by'] ?? null,
            'occurrence_count' => papi_int($i['occurrence_count']),
            'suppressed'       => (bool)(int)$i['suppressed'],
        ];
    }
}

if (!function_exists('papi_alerts')) {
    /**
     * Alert incidents in the acting user's scope through alert_incident_page() (inc/alerting.php): the Alerts page's
     * filters, order and scope, at any offset, with the total.
     *
     * @return array{ok:bool, error?:string, rows?:array, total?:int}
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
        foreach (['firewall_id', 'customer_id'] as $k) {
            $f = papi_id_filter($get, $k);
            if (!$f['ok']) {
                return ['ok' => false, 'error' => $f['error']];
            }
            if ($f['value'] !== null) {
                $filters[$k] = $f['value'];
            }
        }
        $page = alert_incident_page($filters, $limit, $offset);
        return ['ok' => true, 'rows' => array_map('papi_alert_out', $page['rows']), 'total' => $page['total']];
    }
}

// --- customers and sites ---------------------------------------------------------------------------------------------

if (!function_exists('papi_customer_select')) {
    /** Contact details, addresses and notes are not selected: the API returns the organisational record only. */
    function papi_customer_select(): string {
        return 'c.id, c.name, c.code, c.is_active, c.timezone, c.tags, c.created_at, c.updated_at,
                (SELECT COUNT(*) FROM sites s2 WHERE s2.customer_id = c.id) AS site_count,
                (SELECT COUNT(*) FROM firewalls f2 WHERE f2.customer_id = c.id) AS firewall_count';
    }
}

if (!function_exists('papi_customer_out')) {
    function papi_customer_out(array $c): array {
        return [
            'id'             => (int)$c['id'],
            'name'           => (string)$c['name'],
            'code'           => $c['code'],
            'active'         => (bool)(int)$c['is_active'],
            'timezone'       => $c['timezone'],
            'tags'           => array_values(array_filter(array_map('trim', explode(',', (string)$c['tags'])), 'strlen')),
            'site_count'     => (int)$c['site_count'],
            'firewall_count' => (int)$c['firewall_count'],
            'created_at'     => papi_time($c['created_at']),
            'updated_at'     => papi_time($c['updated_at']),
        ];
    }
}

if (!function_exists('papi_customer_row')) {
    /** One customer, or null when missing or outside the acting user's scope (audited). */
    function papi_customer_row(int $id): ?array {
        if ($id < 1) {
            return null;
        }
        if (!scope_can_customer($id)) {
            papi_scope_denied('customer', $id, $id);
            return null;
        }
        $s = db()->prepare('SELECT ' . papi_customer_select() . ' FROM customers c WHERE c.id = ?');
        $s->execute([$id]);
        return $s->fetch(PDO::FETCH_ASSOC) ?: null;
    }
}

if (!function_exists('papi_site_select')) {
    /** Addresses and notes are not selected. */
    function papi_site_select(): string {
        return 's.id, s.customer_id, c.name AS customer_name, s.name, s.code, s.timezone, s.is_active, s.created_at, s.updated_at,
                (SELECT COUNT(*) FROM firewalls f2 WHERE f2.site_id = s.id) AS firewall_count';
    }
}

if (!function_exists('papi_site_out')) {
    function papi_site_out(array $s): array {
        return [
            'id'             => (int)$s['id'],
            'customer'       => ['id' => (int)$s['customer_id'], 'name' => $s['customer_name']],
            'name'           => (string)$s['name'],
            'code'           => $s['code'],
            'timezone'       => $s['timezone'],
            'active'         => (bool)(int)$s['is_active'],
            'firewall_count' => (int)$s['firewall_count'],
            'created_at'     => papi_time($s['created_at']),
            'updated_at'     => papi_time($s['updated_at']),
        ];
    }
}

if (!function_exists('papi_site_row')) {
    /** One site, or null when missing or its customer is outside the acting user's scope (audited). */
    function papi_site_row(int $id): ?array {
        if ($id < 1) {
            return null;
        }
        $s = db()->prepare('SELECT ' . papi_site_select() . ' FROM sites s JOIN customers c ON c.id = s.customer_id WHERE s.id = ?');
        $s->execute([$id]);
        $row = $s->fetch(PDO::FETCH_ASSOC);
        if (!$row) {
            return null;
        }
        if (!scope_can_customer((int)$row['customer_id'])) {
            papi_scope_denied('site', $id, (int)$row['customer_id']);
            return null;
        }
        return $row;
    }
}

// --- backups ---------------------------------------------------------------------------------------------------------

if (!function_exists('papi_backup_select')) {
    /** Metadata only: never the file, its storage path or its stored file name. */
    function papi_backup_select(): string {
        return 'b.id, b.firewall_id, f.hostname, b.backup_type, b.description, b.created_at, b.uploaded_at, b.file_size,
                b.checksum_sha256, b.validated, b.validation_error';
    }
}

if (!function_exists('papi_backup_out')) {
    function papi_backup_out(array $b): array {
        $state = $b['uploaded_at'] !== null ? 'stored' : ($b['validation_error'] !== null && $b['validation_error'] !== '' ? 'failed' : 'pending');
        return [
            'id'               => (int)$b['id'],
            'firewall'         => ['id' => (int)$b['firewall_id'], 'hostname' => $b['hostname']],
            'type'             => $b['backup_type'],
            'description'      => $b['description'],
            'state'            => $state,
            'created_at'       => papi_time($b['created_at']),
            'uploaded_at'      => papi_time($b['uploaded_at']),
            'size_bytes'       => papi_int($b['file_size']),
            'sha256'           => $b['checksum_sha256'],
            'validated'        => (bool)(int)$b['validated'],
            'validation_error' => $b['validation_error'],
        ];
    }
}

if (!function_exists('papi_backup_row')) {
    /** One backup, or null when missing or its firewall is outside the acting user's scope (audited). */
    function papi_backup_row(int $id): ?array {
        if ($id < 1) {
            return null;
        }
        $s = db()->prepare('SELECT ' . papi_backup_select() . ', b.backup_file, b.storage_path
                              FROM backups b JOIN firewalls f ON f.id = b.firewall_id WHERE b.id = ?');
        $s->execute([$id]);
        $row = $s->fetch(PDO::FETCH_ASSOC);
        if (!$row || scope_firewall_denied((int)$row['firewall_id'])) {
            return null;
        }
        return $row;
    }
}

// --- commands --------------------------------------------------------------------------------------------------------

if (!function_exists('papi_command_select')) {
    /** The command text and its output are not selected: they can carry addresses and configuration excerpts. */
    function papi_command_select(): string {
        return 'fc.id, fc.firewall_id, f.hostname, fc.command_type, fc.description, fc.status, fc.created_at, fc.sent_at,
                fc.completed_at, fc.action, fc.parameters, fc.is_raw, fc.risk_level, fc.queued_by_username,
                (fc.result IS NOT NULL AND fc.result <> \'\') AS has_result';
    }
}

if (!function_exists('papi_command_out')) {
    function papi_command_out(array $c): array {
        require_once __DIR__ . '/agent_commands.php';
        $raw = (int)$c['is_raw'] === 1;
        $action = $c['action'] !== null && $c['action'] !== '' ? (string)$c['action'] : null;
        // Parameters only for an action a person can queue; raw shell shows neither its text nor its description.
        $params = null;
        if (!$raw && $action !== null && !agent_action_is_internal($action) && $c['parameters'] !== null) {
            $p = json_decode((string)$c['parameters'], true);
            $params = is_array($p) ? $p : null;
        }
        return [
            'id'           => (int)$c['id'],
            'firewall'     => ['id' => (int)$c['firewall_id'], 'hostname' => $c['hostname']],
            'kind'         => $raw ? 'raw' : 'action',
            'action'       => $action,
            'description'  => $raw ? null : $c['description'],
            'parameters'   => $params,
            'risk'         => $c['risk_level'],
            'status'       => $c['status'],
            'created_at'   => papi_time($c['created_at']),
            'sent_at'      => papi_time($c['sent_at']),
            'completed_at' => papi_time($c['completed_at']),
            'queued_by'    => $c['queued_by_username'],
            'has_result'   => (bool)(int)$c['has_result'],
        ];
    }
}

if (!function_exists('papi_command_row')) {
    /** One command, or null when missing or its firewall is outside the acting user's scope (audited). */
    function papi_command_row(int $id): ?array {
        if ($id < 1) {
            return null;
        }
        $s = db()->prepare('SELECT ' . papi_command_select() . ' FROM firewall_commands fc JOIN firewalls f ON f.id = fc.firewall_id WHERE fc.id = ?');
        $s->execute([$id]);
        $row = $s->fetch(PDO::FETCH_ASSOC);
        if (!$row || scope_firewall_denied((int)$row['firewall_id'])) {
            return null;
        }
        return $row;
    }
}

if (!function_exists('papi_action_catalog')) {
    /**
     * The agent actions the API can queue: the catalogue the UI offers (api/queue_action.php), without internal actions
     * and PAPI_ACTIONS_EXCLUDED. Each says which capability its risk needs and whether the acting user holds it.
     */
    function papi_action_catalog(): array {
        require_once __DIR__ . '/agent_commands.php';
        $out = [];
        foreach (agent_command_catalog() as $id => $entry) {
            if (agent_action_is_internal((string)$id) || in_array($id, PAPI_ACTIONS_EXCLUDED, true)) {
                continue;
            }
            $cap = risk_to_capability((string)$entry['risk']);
            $out[] = [
                'action'     => (string)$id,
                'label'      => $entry['label'],
                'category'   => $entry['category'],
                'risk'       => $entry['risk'],
                'capability' => $cap,
                'allowed'    => can($cap),
                'parameters' => array_map(
                    fn($r) => array_intersect_key($r, array_flip(['type', 'required', 'min', 'max', 'values'])),
                    $entry['params']
                ),
            ];
        }
        return $out;
    }
}

// ---------------------------------------------------------------------------------------------------------------------
// Router
// ---------------------------------------------------------------------------------------------------------------------

if (!function_exists('papi_routes')) {
    /**
     * Every route: "METHOD /path/template" => capability (null = any token). GET needs the token's read scope, POST its
     * write scope. docs/api/openapi.yaml must list exactly these operations (tests/public_api_test.php), and the write
     * routes are pinned in tests/role_gate_test.php.
     *
     * @return array<string, ?string>
     */
    function papi_routes(): array {
        return [
            'GET /me'                              => null,
            'GET /firewalls'                       => 'firewall.view',
            'GET /firewalls/{id}'                  => 'firewall.view',
            'GET /firewalls/{id}/health'           => 'health.view',
            'GET /firewalls/{id}/vulnerabilities'  => 'firewall.view',
            'POST /firewalls/{id}/backups'         => 'backup.create',
            'POST /firewalls/{id}/actions'         => 'command.diagnostic',   // and the action's own risk capability
            'GET /actions'                         => 'command.view',
            'GET /capabilities'                    => 'platform.view',
            'GET /alerts'                          => 'alert.view',
            'GET /alerts/{id}'                     => 'alert.view',
            'POST /alerts/{id}/acknowledge'        => 'alert.acknowledge',
            'POST /alerts/{id}/resolve'            => 'alert.manage',
            'GET /customers'                       => 'customer.view',
            'GET /customers/{id}'                  => 'customer.view',
            'GET /sites'                           => 'site.view',
            'GET /sites/{id}'                      => 'site.view',
            'GET /backups'                         => 'backup.view',
            'GET /backups/{id}'                    => 'backup.view',
            'GET /backups/{id}/download'           => 'backup.download',
            'GET /commands'                        => 'command.view',
            'GET /commands/{id}'                   => 'command.view',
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
    /**
     * The route templates a path matches, by method, and the id in it.
     * An id outside 1..2147483647 comes back as 0, which no object has (404).
     *
     * @return array{methods: array<string,string>, id: ?int}
     */
    function papi_match(string $path): array {
        $methods = [];
        $id = null;
        foreach (array_keys(papi_routes()) as $key) {
            [$method, $template] = explode(' ', $key, 2);
            $re = '~^' . str_replace('\{id\}', '([0-9]{1,10})', preg_quote($template, '~')) . '$~D';
            if (!str_contains($path, '{') && preg_match($re, $path, $m)) {
                $methods[$method] = $template;
                if (isset($m[1])) {
                    $n = (int)$m[1];
                    $id = ($n >= 1 && $n <= 2147483647) ? $n : 0;
                }
            }
        }
        return ['methods' => $methods, 'id' => $id];
    }
}

if (!function_exists('papi_error')) {
    /** @return array{0:int, 1:array, 2:array} */
    function papi_error(int $status, string $code, string $message, array $headers = []): array {
        return [$status, $headers, ['error' => ['code' => $code, 'message' => $message]]];
    }
}

// ---------------------------------------------------------------------------------------------------------------------
// Reads
// ---------------------------------------------------------------------------------------------------------------------

if (!function_exists('papi_capabilities')) {
    /**
     * GET /capabilities: the capability matrix (inc/providers/capabilities.php), repository evidence per action and
     * target, the same for every caller; no firewall data, so no customer scope applies. Filters narrow it; an unknown
     * value is an error rather than an empty answer.
     *
     * @return array{0:int, 1:array, 2:array}
     */
    function papi_capabilities(array $get, array $rl): array {
        require_once __DIR__ . '/providers/capabilities.php';
        $f = [];
        foreach (['target' => array_keys(provider_capability_targets()), 'family' => ['opnsense', 'pfsense'],
                  'evidence' => ['none', 'fixture_tested', 'lab_verified', 'production_validated'],
                  'implementation' => ['implemented', 'unsupported', 'unknown', 'license_limited'],
                  'level' => ['1', '2', '3', '4', '5']] as $k => $allowed) {
            if (!isset($get[$k])) {
                continue;
            }
            if (!is_string($get[$k]) || !in_array($get[$k], $allowed, true)) {
                return papi_error(400, 'invalid_parameter', "{$k} must be one of: " . implode(', ', $allowed), $rl);
            }
            $f[$k] = $get[$k];
        }
        return [200, $rl, ['data' => provider_capability_filter(provider_capability_matrix(), $f),
                           'contract_version' => PROVIDER_CONTRACT_VERSION,
                           'targets' => provider_capability_targets(),
                           'levels' => provider_capability_level_names()]];
    }
}

if (!function_exists('papi_get')) {
    /** @return array{0:int, 1:array, 2:array} */
    function papi_get(string $route, ?int $id, array $get, array $auth, array $rl): array {
        if ($route === '/me') {
            return [200, $rl, ['data' => [
                'user'           => $auth['user'],
                'capabilities'   => capabilities_for_role($auth['user']['role']),
                'access'         => ['name' => $auth['token']['name'], 'scopes' => $auth['token']['scopes'],
                                     'expires_at' => papi_time($auth['token']['expires_at'])],
                'customer_scope' => scope_customer_ids(),
                'limits'         => ['requests_per_minute' => papi_rate_limit(), 'writes_per_minute' => papi_write_rate_limit()],
            ]]];
        }
        // Catalogues: the same for every caller in scope, no ids.
        $catalogues = [
            '/actions'      => function () use ($rl): array {
                require_once __DIR__ . '/agent_commands.php';
                return [200, $rl, ['data' => papi_action_catalog(), 'services' => agent_service_allowlist()]];
            },
            '/capabilities' => fn(): array => papi_capabilities($get, $rl),
        ];
        if (isset($catalogues[$route])) {
            return $catalogues[$route]();
        }

        // Lists.
        if (in_array($route, ['/firewalls', '/alerts', '/customers', '/sites', '/backups', '/commands'], true)) {
            $pg = papi_paging($get);
            if (!$pg['ok']) {
                return papi_error(400, 'invalid_parameter', $pg['error'], $rl);
            }
            if ($route === '/firewalls') {
                $res = papi_firewalls_list($pg['limit'], $pg['offset']);
                return papi_list_response($res['rows'], $res['total'], $pg, $rl);
            }
            if ($route === '/alerts') {
                $res = papi_alerts($get, $pg['limit'], $pg['offset']);
                if (!$res['ok']) {
                    return papi_error(400, 'invalid_parameter', $res['error'], $rl);
                }
                return papi_list_response($res['rows'], $res['total'], $pg, $rl);
            }
            if ($route === '/customers') {
                [$w, $p] = scope_sql('c.id');
                $res = papi_page_query(papi_customer_select(), "FROM customers c WHERE {$w}", 'c.name, c.id', $p, $pg['limit'], $pg['offset']);
                return papi_list_response(array_map('papi_customer_out', $res['rows']), $res['total'], $pg, $rl);
            }
            if ($route === '/sites') {
                $cf = papi_id_filter($get, 'customer_id');
                if (!$cf['ok']) {
                    return papi_error(400, 'invalid_parameter', $cf['error'], $rl);
                }
                [$w, $p] = scope_sql('s.customer_id');
                if ($cf['value'] !== null) {
                    $w .= ' AND s.customer_id = ?';
                    $p[] = $cf['value'];
                }
                $res = papi_page_query(papi_site_select(), "FROM sites s JOIN customers c ON c.id = s.customer_id WHERE {$w}",
                                       'c.name, s.name, s.id', $p, $pg['limit'], $pg['offset']);
                return papi_list_response(array_map('papi_site_out', $res['rows']), $res['total'], $pg, $rl);
            }
            $ff = papi_id_filter($get, 'firewall_id');
            if (!$ff['ok']) {
                return papi_error(400, 'invalid_parameter', $ff['error'], $rl);
            }
            [$w, $p] = scope_sql('f.customer_id');
            if ($ff['value'] !== null) {
                $w .= ($route === '/backups' ? ' AND b.firewall_id = ?' : ' AND fc.firewall_id = ?');
                $p[] = $ff['value'];
            }
            if ($route === '/backups') {
                $res = papi_page_query(papi_backup_select(), "FROM backups b JOIN firewalls f ON f.id = b.firewall_id WHERE {$w}",
                                       'b.created_at DESC, b.id DESC', $p, $pg['limit'], $pg['offset']);
                return papi_list_response(array_map('papi_backup_out', $res['rows']), $res['total'], $pg, $rl);
            }
            if (isset($get['status'])) {
                if (!in_array($get['status'], ['pending', 'sent', 'completed', 'failed', 'cancelled'], true)) {
                    return papi_error(400, 'invalid_parameter', 'status must be pending, sent, completed, failed or cancelled', $rl);
                }
                $w .= ' AND fc.status = ?';
                $p[] = $get['status'];
            }
            $res = papi_page_query(papi_command_select(), "FROM firewall_commands fc JOIN firewalls f ON f.id = fc.firewall_id WHERE {$w}",
                                   'fc.id DESC', $p, $pg['limit'], $pg['offset']);
            return papi_list_response(array_map('papi_command_out', $res['rows']), $res['total'], $pg, $rl);
        }

        // Single objects: missing and out of scope are the same 404.
        $notFound = papi_error(404, 'not_found', 'Not found', $rl);
        $id = (int)$id;
        if (str_starts_with($route, '/firewalls/')) {
            $fw = papi_firewall_row($id);
            if ($fw === null) {
                return $notFound;
            }
            if ($route === '/firewalls/{id}') {
                return [200, $rl, ['data' => papi_firewall_out($fw)]];
            }
            if ($route === '/firewalls/{id}/health') {
                return [200, $rl, ['data' => papi_firewall_health($fw)]];
            }
            return [200, $rl, ['data' => papi_firewall_vulns($fw)]];
        }
        if ($route === '/alerts/{id}') {
            require_once __DIR__ . '/alerting.php';
            $inc = alert_incident_scoped($id);
            if ($inc === null && $id > 0) {
                papi_scope_denied_incident($id);
            }
            return $inc === null ? $notFound : [200, $rl, ['data' => papi_alert_out($inc)]];
        }
        if ($route === '/customers/{id}') {
            $c = papi_customer_row($id);
            return $c === null ? $notFound : [200, $rl, ['data' => papi_customer_out($c)]];
        }
        if ($route === '/sites/{id}') {
            $s = papi_site_row($id);
            return $s === null ? $notFound : [200, $rl, ['data' => papi_site_out($s)]];
        }
        if ($route === '/commands/{id}') {
            $c = papi_command_row($id);
            return $c === null ? $notFound : [200, $rl, ['data' => papi_command_out($c)]];
        }
        $b = papi_backup_row($id);
        if ($b === null) {
            return $notFound;
        }
        if ($route === '/backups/{id}') {
            return [200, $rl, ['data' => papi_backup_out($b)]];
        }
        // /backups/{id}/download: the configuration itself, with the checks of api/download_backup.php (backup.download,
        // customer scope) and the same audit entry.
        require_once __DIR__ . '/backup_storage.php';
        $path = resolve_backup_path($b);
        if ($path === null) {
            return $notFound;
        }
        audit_log('backup.download', [
            'object_type' => 'backup',
            'object_id'   => (string)$id,
            'firewall_id' => (int)$b['firewall_id'],
            'message'     => 'Configuration backup downloaded through the public API',
            'metadata'    => ['via' => 'public_api', 'api_access_id' => $auth['token']['id']],
        ]);
        $name = preg_replace('/[^A-Za-z0-9._-]+/', '_', (string)$b['hostname']) . '_' . date('Y-m-d_H-i-s', (int)strtotime((string)$b['created_at'])) . '.xml';
        return [200, $rl + [
            'Content-Type'        => 'application/xml',
            'Content-Disposition' => 'attachment; filename="' . $name . '"',
        ], ['__file' => $path]];
    }
}

if (!function_exists('papi_scope_denied_incident')) {
    /** An incident id that exists but is outside the acting user's scope is audited like any scope denial. */
    function papi_scope_denied_incident(int $id): void {
        $s = db()->prepare('SELECT COUNT(*) FROM alert_incidents WHERE id = ?');
        $s->execute([$id]);
        if ((int)$s->fetchColumn() > 0) {
            papi_scope_denied('incident', $id);
        }
    }
}

// ---------------------------------------------------------------------------------------------------------------------
// Writes
// ---------------------------------------------------------------------------------------------------------------------

if (!function_exists('papi_idempotency_key')) {
    /**
     * The request's Idempotency-Key header: null when absent, false when malformed.
     * @return string|false|null
     */
    function papi_idempotency_key(array $server) {
        $k = $server['HTTP_IDEMPOTENCY_KEY'] ?? null;
        if ($k === null) {
            return null;
        }
        return is_string($k) && preg_match('/^[A-Za-z0-9_.:-]{8,100}$/D', $k) ? $k : false;
    }
}

if (!function_exists('papi_idem_begin')) {
    /**
     * Claim an Idempotency-Key for this token, or find what it already answered.
     *
     * @return array{state:string, id?:int, status?:int, body?:array} state: new | replay | mismatch | busy
     */
    function papi_idem_begin(int $tokenId, string $key, string $requestHash): array {
        db()->prepare('DELETE FROM api_idempotency_keys WHERE created_at < NOW() - INTERVAL ' . (int)PAPI_IDEM_HOURS . ' HOUR
                          OR (status_code IS NULL AND created_at < NOW() - INTERVAL 5 MINUTE)')->execute();
        $ins = db()->prepare('INSERT IGNORE INTO api_idempotency_keys (token_id, idem_key, request_sha256) VALUES (?, ?, ?)');
        $ins->execute([$tokenId, $key, $requestHash]);
        if ($ins->rowCount() === 1) {
            return ['state' => 'new', 'id' => (int)db()->lastInsertId()];
        }
        $s = db()->prepare('SELECT id, request_sha256, status_code, response_body FROM api_idempotency_keys WHERE token_id = ? AND idem_key = ?');
        $s->execute([$tokenId, $key]);
        $row = $s->fetch(PDO::FETCH_ASSOC);
        if (!$row) {
            return ['state' => 'busy'];
        }
        if (!hash_equals((string)$row['request_sha256'], $requestHash)) {
            return ['state' => 'mismatch'];
        }
        if ($row['status_code'] === null) {
            return ['state' => 'busy'];
        }
        $body = json_decode((string)$row['response_body'], true);
        return ['state' => 'replay', 'status' => (int)$row['status_code'], 'body' => is_array($body) ? $body : []];
    }
}

if (!function_exists('papi_idem_finish')) {
    /** Store the response for a claimed key; a server error releases the key so the client can retry. */
    function papi_idem_finish(int $rowId, int $status, array $body): void {
        if ($status >= 500) {
            db()->prepare('DELETE FROM api_idempotency_keys WHERE id = ?')->execute([$rowId]);
            return;
        }
        db()->prepare('UPDATE api_idempotency_keys SET status_code = ?, response_body = ? WHERE id = ?')
            ->execute([$status, json_encode(papi_scrub($body), JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE | JSON_INVALID_UTF8_SUBSTITUTE), $rowId]);
    }
}

if (!function_exists('papi_body')) {
    /**
     * Media type, size and shape of a write's body.
     * @return array{ok:bool, in?:array, error?:array}
     */
    function papi_body(array $server, string $raw, array $rl): array {
        $ct = (string)($server['CONTENT_TYPE'] ?? $server['HTTP_CONTENT_TYPE'] ?? '');
        if (strtolower(trim(explode(';', $ct, 2)[0])) !== 'application/json') {
            return ['ok' => false, 'error' => papi_error(415, 'unsupported_media_type', 'Send the body as Content-Type: application/json', $rl)];
        }
        $len = $server['CONTENT_LENGTH'] ?? $server['HTTP_CONTENT_LENGTH'] ?? null;
        if ((is_string($len) && ctype_digit($len) && (int)$len > PAPI_BODY_MAX) || strlen($raw) > PAPI_BODY_MAX) {
            return ['ok' => false, 'error' => papi_error(413, 'payload_too_large', 'The body may be at most ' . PAPI_BODY_MAX . ' bytes', $rl)];
        }
        $trim = trim($raw);
        if ($trim === '') {
            return ['ok' => true, 'in' => []];
        }
        $in = $trim[0] === '{' ? json_decode($trim, true, 8) : null;
        if (!is_array($in)) {
            return ['ok' => false, 'error' => papi_error(400, 'invalid_body', 'The body must be a JSON object', $rl)];
        }
        return ['ok' => true, 'in' => $in];
    }
}

if (!function_exists('papi_only_keys')) {
    /** null when $in has only $allowed keys, else the error message. */
    function papi_only_keys(array $in, array $allowed): ?string {
        $extra = array_diff(array_map('strval', array_keys($in)), $allowed);
        if ($extra) {
            return 'Unexpected field ' . substr((string)reset($extra), 0, 40) . ($allowed ? '; allowed: ' . implode(', ', $allowed) : '; this route takes no fields');
        }
        return null;
    }
}

if (!function_exists('papi_note')) {
    /** An optional note field: a string of at most 255 characters. @return array{ok:bool, note?:string, error?:string} */
    function papi_note(array $in): array {
        if (!array_key_exists('note', $in) || $in['note'] === null) {
            return ['ok' => true, 'note' => ''];
        }
        if (!is_string($in['note']) || mb_strlen($in['note']) > 255) {
            return ['ok' => false, 'error' => 'note must be a string of at most 255 characters'];
        }
        return ['ok' => true, 'note' => trim((string)preg_replace('/[\x00-\x1F\x7F]+/u', ' ', $in['note']))];
    }
}

if (!function_exists('papi_post')) {
    /**
     * One write, after authentication, scope and route capability. Returns [status, headers, body, object].
     *
     * @return array{0:int, 1:array, 2:array, 3:array}
     */
    function papi_post(string $route, int $id, string $path, array $server, string $raw, array $auth, array $rl): array {
        $obj = ['type' => str_starts_with($route, '/alerts/') ? 'incident' : 'firewall', 'id' => $id, 'firewall_id' => null];
        $out = function (array $r) use (&$obj): array { return [$r[0], $r[1], $r[2], $obj]; };

        $n = papi_rate_hit('wtok:' . $auth['token']['id']);
        if ($n > papi_write_rate_limit()) {
            return $out(papi_error(429, 'rate_limited', 'Too many requests', $rl + ['Retry-After' => (string)(60 - (time() % 60))]));
        }
        $b = papi_body($server, $raw, $rl);
        if (!$b['ok']) {
            return $out($b['error']);
        }
        $in = $b['in'];
        $notFound = papi_error(404, 'not_found', 'Not found', $rl);
        $bad = fn(string $msg) => papi_error(400, 'invalid_body', $msg, $rl);

        // The object, in the acting user's scope.
        $inc = null;
        $fw = null;
        if ($obj['type'] === 'incident') {
            require_once __DIR__ . '/alerting.php';
            $inc = alert_incident_scoped($id);
            if ($inc === null) {
                if ($id > 0) {
                    papi_scope_denied_incident($id);
                }
                return $out($notFound);
            }
            $obj['firewall_id'] = $inc['firewall_id'] !== null ? (int)$inc['firewall_id'] : null;
        } else {
            $fw = papi_firewall_row($id);
            if ($fw === null) {
                return $out($notFound);
            }
            $obj['firewall_id'] = $id;
        }

        // The body, and the action's own capability.
        $note = '';
        $description = null;
        $built = null;
        if ($inc !== null) {
            if ($err = papi_only_keys($in, ['note'])) {
                return $out($bad($err));
            }
            $nr = papi_note($in);
            if (!$nr['ok']) {
                return $out($bad($nr['error']));
            }
            $note = $nr['note'];
        } elseif ($route === '/firewalls/{id}/backups') {
            if ($err = papi_only_keys($in, ['description'])) {
                return $out($bad($err));
            }
            if (isset($in['description']) && (!is_string($in['description']) || mb_strlen($in['description']) > 255)) {
                return $out($bad('description must be a string of at most 255 characters'));
            }
            $description = isset($in['description']) ? trim((string)preg_replace('/[\x00-\x1F\x7F]+/u', ' ', $in['description'])) : null;
        } else {
            require_once __DIR__ . '/agent_commands.php';
            if ($err = papi_only_keys($in, ['action', 'parameters'])) {
                return $out($bad($err));
            }
            $action = $in['action'] ?? null;
            $params = $in['parameters'] ?? [];
            if (!is_string($action) || $action === '' || strlen($action) > 64 || !is_array($params)) {
                return $out($bad('action must be an action id from GET /actions and parameters an object'));
            }
            // Manager-internal actions are never queued from a request, whatever the role: the answer is the one an
            // unknown action gets.
            if (agent_action_is_internal($action)) {
                audit_log('command.action', [
                    'success'     => false,
                    'firewall_id' => $id,
                    'message'     => 'Rejected structured action: internal action (public API)',
                    'metadata'    => ['action' => $action],
                ]);
                return $out($bad('Unknown action'));
            }
            if (in_array($action, PAPI_ACTIONS_EXCLUDED, true)) {
                return $out($bad('Use POST /firewalls/{id}/backups for a configuration backup'));
            }
            $built = build_structured_command($action, $params, platform_firewall($id));
            if (!$built['ok']) {
                audit_log('command.action', [
                    'success'     => false,
                    'firewall_id' => $id,
                    'message'     => 'Rejected structured action: ' . $built['error'] . ' (public API)',
                    'metadata'    => ['action' => $action, 'parameters' => $params],
                ]);
                return $out($bad($built['error']));
            }
            $built['action'] = $action;
            // The catalogue says how dangerous the action is; the permission matrix says who may run something that
            // dangerous - exactly as api/queue_action.php decides it.
            $need = risk_to_capability((string)$built['risk']);
            if (!can($need)) {
                audit_log('authz.denied', [
                    'success'     => false,
                    'firewall_id' => $id,
                    'object_type' => 'firewall',
                    'object_id'   => (string)$id,
                    'message'     => sprintf('Role "%s" denied capability "%s" (public API)', current_role() ?? 'anonymous', $need),
                    'metadata'    => ['capability' => $need, 'action' => $action],
                ]);
                return $out(papi_error(403, 'forbidden', 'Your role does not permit this', $rl));
            }
        }

        // Idempotency: only now, after every check above has passed again for this request.
        $key = papi_idempotency_key($server);
        if ($key === false) {
            return $out(papi_error(400, 'invalid_parameter', 'Idempotency-Key must be 8 to 100 characters of A-Z a-z 0-9 _ . : -', $rl));
        }
        $idemRow = null;
        if ($key !== null) {
            $hash = hash('sha256', 'POST ' . $path . "\n" . json_encode($in, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE));
            $claim = papi_idem_begin((int)$auth['token']['id'], $key, $hash);
            if ($claim['state'] === 'mismatch') {
                return $out(papi_error(422, 'idempotency_key_reused', 'This Idempotency-Key was used for a different request', $rl));
            }
            if ($claim['state'] === 'busy') {
                return $out(papi_error(409, 'idempotency_in_progress', 'A request with this Idempotency-Key is still being processed', $rl));
            }
            if ($claim['state'] === 'replay') {
                $obj['replayed'] = true;
                return $out([$claim['status'], $rl + ['Idempotent-Replayed' => 'true'], $claim['body']]);
            }
            $idemRow = $claim['id'];
        }

        try {
            $res = papi_post_execute($route, $id, $inc, $fw, $note, $description, $built, $auth, $rl);
        } catch (Throwable $e) {
            if ($idemRow !== null) {
                papi_idem_finish($idemRow, 500, []);
            }
            throw $e;
        }
        if ($idemRow !== null) {
            papi_idem_finish($idemRow, $res[0], $res[2]);
        }
        return $out($res);
    }
}

if (!function_exists('papi_post_execute')) {
    /** @return array{0:int, 1:array, 2:array} */
    function papi_post_execute(string $route, int $id, ?array $inc, ?array $fw, string $note, ?string $description, ?array $built, array $auth, array $rl): array {
        if ($inc !== null) {
            $reload = fn() => alert_incident_scoped($id);
            if ($route === '/alerts/{id}/acknowledge') {
                if ($inc['status'] === 'open') {
                    $r = alert_acknowledge($id, $note !== '' ? $note : 'Acknowledged through the API');
                    $now = $reload();
                    if ($r['ok'] && $now !== null) {
                        return [200, $rl, ['data' => papi_alert_out($now), 'changed' => true]];
                    }
                    $inc = $now ?? $inc;
                }
                if ($inc['status'] === 'acknowledged') {
                    return [200, $rl, ['data' => papi_alert_out($inc), 'changed' => false]];
                }
                return papi_error(409, 'invalid_state', 'The incident is resolved', $rl);
            }
            // resolve
            if ($inc['status'] !== 'resolved') {
                $reason = 'Resolved through the API by ' . ($auth['user']['username']) . ($note !== '' ? ': ' . $note : '');
                $raw = db()->prepare('SELECT * FROM alert_incidents WHERE id = ?');
                $raw->execute([$id]);
                $full = $raw->fetch(PDO::FETCH_ASSOC);
                if ($full && alert_resolve_incident($full, $reason, null, true)) {
                    return [200, $rl, ['data' => papi_alert_out($reload() ?? $inc), 'changed' => true]];
                }
                $inc = $reload() ?? $inc;
            }
            return [200, $rl, ['data' => papi_alert_out($inc), 'changed' => false]];
        }

        require_once __DIR__ . '/agent_commands.php';
        if ($route === '/firewalls/{id}/backups') {
            // As api/create_backup.php: a backups row, then the upload command through the shared queue.
            require_once __DIR__ . '/backup_storage.php';
            $file = "manual-backup-{$id}-" . date('Y-m-d_H-i-s') . '-' . substr(microtime(), 2, 6) . '.xml';
            db()->prepare("INSERT INTO backups (firewall_id, backup_file, backup_type, description, created_at) VALUES (?, ?, 'manual', ?, NOW())")
                ->execute([$id, $file, $description !== null && $description !== '' ? $description : 'Requested through the API']);
            $backupId = (int)db()->lastInsertId();
            $queued = queue_firewall_command($id, build_backup_upload_command($id, $backupId, $file), 'Create manual configuration backup',
                ['is_raw' => false, 'action' => 'retrieve_config', 'risk' => 'MEDIUM']);
            if (!$queued['ok']) {
                db()->prepare('DELETE FROM backups WHERE id = ? AND backup_file = ?')->execute([$backupId, $file]);
                return papi_error(409, 'not_queued', (string)$queued['error'], $rl);
            }
            $b = papi_backup_row($backupId);
            $c = papi_command_row((int)$queued['command_id']);
            return [202, $rl, ['data' => ['backup' => $b ? papi_backup_out($b) : null, 'command' => $c ? papi_command_out($c) : null]]];
        }

        // /firewalls/{id}/actions
        $queued = queue_firewall_command($id, $built['command'], $built['label'],
            ['is_raw' => false, 'action' => $built['action'], 'parameters' => $built['params'], 'risk' => $built['risk']]);
        if (!$queued['ok']) {
            return papi_error(409, 'not_queued', (string)$queued['error'], $rl);
        }
        $c = papi_command_row((int)$queued['command_id']);
        return [202, $rl, ['data' => $c ? papi_command_out($c) : null]];
    }
}

// ---------------------------------------------------------------------------------------------------------------------
// Entry point
// ---------------------------------------------------------------------------------------------------------------------

if (!function_exists('papi_handle')) {
    /**
     * Answer one request. Returns [status, headers, body]; api/v1/index.php writes them out. A body with a '__file' key
     * is a file to send as it is (a backup download), not JSON. The caller has made sure no session is in effect.
     *
     * @return array{0:int, 1:array<string,string>, 2:array}
     */
    function papi_handle(array $server, array $get, string $rawBody = ''): array {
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

        $method = strtoupper((string)($server['REQUEST_METHOD'] ?? 'GET'));
        $path = papi_request_path($server, $get);
        $m = papi_match($path);
        if (!$m['methods']) {
            return papi_error(404, 'not_found', 'Not found', $rl);
        }
        if (!isset($m['methods'][$method])) {
            $allow = implode(', ', array_keys($m['methods']));
            return papi_error(405, 'method_not_allowed', 'Method not allowed', $rl + ['Allow' => $allow]);
        }
        $route = $m['methods'][$method];
        $id = $m['id'];
        $isWrite = $method !== 'GET';

        $res = (function () use ($method, $route, $id, $path, $server, $get, $rawBody, $auth, $rl, $isWrite): array {
            $obj = ['type' => null, 'id' => $id, 'firewall_id' => null];
            $need = $isWrite ? 'write' : 'read';
            if (!in_array($need, $auth['token']['scopes'], true)) {
                return [403, $rl, ['error' => ['code' => 'insufficient_scope', 'message' => "The token does not have the {$need} scope"]], $obj];
            }
            $cap = papi_routes()["{$method} {$route}"];
            if ($cap !== null && !can($cap)) {
                if ($isWrite) {
                    audit_log('authz.denied', [
                        'success'  => false,
                        'message'  => sprintf('Role "%s" denied capability "%s" (public API)', current_role() ?? 'anonymous', $cap),
                        'metadata' => ['capability' => $cap, 'route' => "{$method} {$route}"],
                    ]);
                }
                return [403, $rl, ['error' => ['code' => 'forbidden', 'message' => 'Your role does not permit this']], $obj];
            }
            try {
                if (!$isWrite) {
                    $r = papi_get($route, $id, $get, $auth, $rl);
                    return [$r[0], $r[1], $r[2], $obj];
                }
                return papi_post($route, (int)$id, $path, $server, $rawBody, $auth, $rl);
            } catch (Throwable $e) {
                error_log('OPNMGR public API: ' . $e->getMessage());
                return [500, $rl, ['error' => ['code' => 'server_error', 'message' => 'Internal error']], $obj];
            }
        })();

        // Every write request is audited with its outcome, except rate-limit refusals (a flood must not fill the log).
        if ($isWrite && $res[0] !== 429) {
            $obj = $res[3];
            audit_log('api.write', [
                'success'     => $res[0] < 400,
                'object_type' => $obj['type'],
                'object_id'   => $obj['id'] !== null ? (string)$obj['id'] : null,
                'firewall_id' => $obj['firewall_id'],
                'message'     => sprintf('Public API %s %s: HTTP %d%s', $method, $path, $res[0], !empty($obj['replayed']) ? ' (idempotent replay)' : ''),
                'metadata'    => [
                    'route'           => "{$method} {$route}",
                    'status'          => $res[0],
                    'error'           => $res[2]['error']['code'] ?? null,
                    'api_access_id'   => $auth['token']['id'],   // the token's row id ('token' keys are redacted by audit_log)
                    'idempotency_key' => is_string($server['HTTP_IDEMPOTENCY_KEY'] ?? null) ? substr($server['HTTP_IDEMPOTENCY_KEY'], 0, 100) : null,
                    'replayed'        => !empty($obj['replayed']),
                ],
            ]);
        }
        return [$res[0], $res[1], $res[2]];
    }
}
