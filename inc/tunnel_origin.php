<?php
/**
 * Separate origin for firewall web UIs (roadmap security.tunnel_origin).
 *
 * tunnel_proxy.php shows a firewall's web UI through an SSH tunnel. Served on the manager's own origin, any script in
 * that UI (a compromised or malicious firewall) runs with the manager's origin: it could read manager pages and act
 * with the operator's session. With the setting tunnel_origin_url (e.g. https://fwui.example, its own DNS name and
 * certificate, pointing at this server) the UI is served only there:
 *
 *   manager origin  /tunnel_proxy.php?session=N   signed-in check as before, then a one-time handoff token (60 s,
 *                                                 bound to the session and the user) and a redirect to the tunnel origin
 *   tunnel origin   /tunnel_origin_handoff.php    redeems the token once, sets a host-only cookie opnmgr_tunnel_N
 *                                                 (Secure, HttpOnly, SameSite=Lax) and redirects to the proxy
 *   tunnel origin   /tunnel_proxy.php?session=N   authenticated by that cookie only; the manager session cookie is
 *                                                 host-only and never reaches this host
 *   tunnel origin   anything else                 404: no manager page is ever served on the tunnel origin
 *
 * Unset (the default) nothing changes. Tokens are stored as SHA-256 hashes only.
 */

if (!function_exists('tunnel_origin')) {
    define('TUNNEL_ORIGIN_HANDOFF_TTL', 60);
    define('TUNNEL_ORIGIN_SCRIPTS', ['tunnel_proxy.php', 'tunnel_origin_handoff.php']);

    /** Validate a tunnel origin value: https, a DNS name (no IP, no path/query/userinfo), optional port. */
    function tunnel_origin_parse(string $url): ?array
    {
        $url = trim($url);
        if ($url === '' || !preg_match('#^https://([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+)(?::(\d{1,5}))?/?$#i', $url, $m)) {
            return null;
        }
        $host = strtolower($m[1]);
        $port = isset($m[2]) && $m[2] !== '' ? (int)$m[2] : 443;
        if ($port < 1 || $port > 65535 || filter_var($host, FILTER_VALIDATE_IP) || !preg_match('/[a-z]/', substr($host, strrpos($host, '.') + 1))) {
            return null;
        }
        return ['host' => $host, 'port' => $port, 'origin' => 'https://' . $host . ($port !== 443 ? ':' . $port : '')];
    }

    /** The configured tunnel origin, or null (feature off). */
    function tunnel_origin(): ?array
    {
        try {
            $q = db()->prepare("SELECT value FROM settings WHERE name = 'tunnel_origin_url'");
            $q->execute();
            $v = $q->fetchColumn();
        } catch (Throwable $e) {
            $v = false;
        }
        return $v === false ? null : tunnel_origin_parse((string)$v);
    }

    /** Is this request addressed to the tunnel origin's host? */
    function tunnel_origin_is_request(?array $to = null): bool
    {
        $to ??= tunnel_origin();
        if (!$to) { return false; }
        $h = strtolower((string)($_SERVER['HTTP_HOST'] ?? ''));
        $host = preg_replace('/:\d+$/', '', $h);
        return $host === $to['host'];
    }

    /** Called from bootstrap: on the tunnel origin, only the proxy and the handoff are served. */
    function tunnel_origin_guard(): void
    {
        if (!isset($_SERVER['HTTP_HOST']) || !tunnel_origin_is_request()) { return; }
        if (!in_array(basename((string)($_SERVER['SCRIPT_NAME'] ?? '')), TUNNEL_ORIGIN_SCRIPTS, true)) {
            http_response_code(404);
            header('Content-Type: text/plain');
            echo 'Not found';
            exit;
        }
    }

    function tunnel_origin_cookie_name(int $sessionId): string
    {
        return 'opnmgr_tunnel_' . $sessionId;
    }

    /** Manager side: a one-time handoff token for this tunnel session and user. Returns the URL to send the browser to. */
    function tunnel_origin_handoff_issue(int $sessionId, int $userId, string $nextPath = ''): ?string
    {
        $to = tunnel_origin();
        if (!$to) { return null; }
        $t = rtrim(strtr(base64_encode(random_bytes(32)), '+/', '-_'), '=');
        db()->prepare("INSERT INTO tunnel_origin_tokens (kind, token_hash, session_id, user_id, next_path, expires_at)
                       VALUES ('handoff', ?, ?, ?, ?, DATE_ADD(NOW(), INTERVAL " . TUNNEL_ORIGIN_HANDOFF_TTL . " SECOND))")
            ->execute([hash('sha256', $t), $sessionId, $userId, substr($nextPath, 0, 1024)]);
        db()->exec("DELETE FROM tunnel_origin_tokens WHERE expires_at < DATE_SUB(NOW(), INTERVAL 1 DAY)");
        return $to['origin'] . '/tunnel_origin_handoff.php?session=' . $sessionId . '&t=' . rawurlencode($t);
    }

    /**
     * Tunnel origin side: redeem a handoff token once. On success returns the grant cookie value (to set) and where to go.
     * @return array{ok:bool, error:string, cookie:string, session_id:int, next:string, expires:int}
     */
    function tunnel_origin_handoff_redeem(int $sessionId, string $token): array
    {
        $fail = fn(string $e) => ['ok' => false, 'error' => $e, 'cookie' => '', 'session_id' => 0, 'next' => '', 'expires' => 0];
        if ($token === '' || strlen($token) > 128) { return $fail('Missing or invalid hand-over token'); }
        $hash = hash('sha256', $token);
        $u = db()->prepare("UPDATE tunnel_origin_tokens SET used_at = NOW()
                             WHERE kind = 'handoff' AND token_hash = ? AND session_id = ? AND used_at IS NULL AND expires_at >= NOW()");
        $u->execute([$hash, $sessionId]);
        if ($u->rowCount() !== 1) { return $fail('The hand-over link is invalid, expired or already used. Open the firewall again from OPNManager.'); }
        $q = db()->prepare("SELECT user_id, next_path FROM tunnel_origin_tokens WHERE token_hash = ?");
        $q->execute([$hash]);
        $row = $q->fetch(PDO::FETCH_ASSOC);
        $s = db()->prepare("SELECT status, expires_at FROM ssh_access_sessions WHERE id = ?");
        $s->execute([$sessionId]);
        $sess = $s->fetch(PDO::FETCH_ASSOC);
        if (!$sess || $sess['status'] !== 'active') { return $fail('The tunnel session is no longer active'); }
        $exp = $sess['expires_at'] ? strtotime((string)$sess['expires_at']) : time() + 3600;
        if ($exp <= time()) { return $fail('The tunnel session has expired'); }
        $grant = rtrim(strtr(base64_encode(random_bytes(32)), '+/', '-_'), '=');
        db()->prepare("INSERT INTO tunnel_origin_tokens (kind, token_hash, session_id, user_id, expires_at) VALUES ('grant', ?, ?, ?, FROM_UNIXTIME(?))")
            ->execute([hash('sha256', $grant), $sessionId, (int)$row['user_id'], $exp]);
        return ['ok' => true, 'error' => '', 'cookie' => $grant, 'session_id' => $sessionId, 'next' => (string)$row['next_path'], 'expires' => $exp];
    }

    /** Tunnel origin side: the user a grant cookie stands for, or null. */
    function tunnel_origin_grant_user(int $sessionId, ?string $cookie = null): ?int
    {
        $cookie ??= (string)($_COOKIE[tunnel_origin_cookie_name($sessionId)] ?? '');
        if ($cookie === '' || strlen($cookie) > 128) { return null; }
        $q = db()->prepare("SELECT user_id FROM tunnel_origin_tokens WHERE kind = 'grant' AND token_hash = ? AND session_id = ? AND expires_at >= NOW()");
        $q->execute([hash('sha256', $cookie), $sessionId]);
        $uid = $q->fetchColumn();
        return $uid === false ? null : (int)$uid;
    }

    /**
     * Tunnel origin side: act as the granted user for this request only (no manager session is created or written).
     * Returns false if the user no longer exists or is disabled.
     */
    function tunnel_origin_become(int $userId): bool
    {
        $q = db()->prepare('SELECT id, username, role, session_version FROM users WHERE id = ? AND (is_active IS NULL OR is_active = 1)');
        $q->execute([$userId]);
        $u = $q->fetch(PDO::FETCH_ASSOC);
        if (!$u) { return false; }
        if (session_status() === PHP_SESSION_ACTIVE) { session_abort(); }   // never persist a manager login on this host
        $_SESSION = ['user_id' => (int)$u['id'], 'username' => $u['username'], 'role' => $u['role'],
                     'session_version' => (int)($u['session_version'] ?? 0), 'tunnel_origin' => true];
        return true;
    }
}
