<?php
/**
 * Ollama (self-hosted AI) requests through the integrations SSRF guard.
 *
 * The Ollama endpoint is an administrator-set URL (stored, encrypted, in ai_settings.api_key). It used to be passed
 * straight to curl: any scheme curl speaks, redirects, and any address, including loopback services, the LAN and cloud
 * metadata. It now goes through integration_http_request() (inc/integrations/http.php), like every connector and the
 * SSO client: http(s) only, no credentials in the URL, resolved once and pinned (no DNS rebinding), no redirects, the
 * body capped.
 *
 * Ollama usually runs on the manager itself or on the LAN, which that guard refuses by default. The setting
 * ai_ollama_allow_private = 1 ("Allow a private-network Ollama endpoint" on Settings > AI) allows private, loopback and
 * other internal addresses, and plain http with them, exactly like "allow internal endpoint" on an integration and
 * "allow internal" for SSO. It is off unless an administrator turns it on. Even with it on, link-local addresses
 * (169.254.0.0/16, which includes the cloud metadata service, fe80::/10 and fd00:ec2::254) are always refused:
 * no Ollama server lives there.
 *
 * @since 3.124.x (deferred review items)
 */

require_once __DIR__ . '/integrations/http.php';

if (!function_exists('ai_ollama_allow_private')) {
    /** Whether the administrator allowed an Ollama endpoint on a private / internal address. Off unless set to 1. */
    function ai_ollama_allow_private(): bool
    {
        try {
            $s = db()->prepare('SELECT `value` FROM settings WHERE `name` = ?');
            $s->execute(['ai_ollama_allow_private']);
            return (string)$s->fetchColumn() === '1';
        } catch (Throwable $e) {
            return false;
        }
    }
}

if (!function_exists('ai_ollama_base_url')) {
    /**
     * The endpoint's base URL (scheme, host, optional port and path), or null with the reason. Query strings,
     * fragments and credentials are refused rather than dropped.
     *
     * @return array{0: ?string, 1: string}
     */
    function ai_ollama_base_url(string $endpoint): array
    {
        $endpoint = trim($endpoint);
        if ($endpoint === '') {
            return [null, 'no Ollama endpoint is configured'];
        }
        $p = parse_url($endpoint);
        if ($p === false || empty($p['scheme']) || empty($p['host'])) {
            return [null, 'the Ollama endpoint must be a URL such as http://ollama.lan:11434'];
        }
        if (!in_array(strtolower($p['scheme']), ['http', 'https'], true)) {
            return [null, 'the Ollama endpoint must use http or https'];
        }
        if (isset($p['query']) || isset($p['fragment']) || isset($p['user']) || isset($p['pass'])) {
            return [null, 'the Ollama endpoint must not carry a query, fragment or credentials'];
        }
        return [rtrim($endpoint, '/'), ''];
    }
}

if (!function_exists('ai_ollama_request')) {
    /**
     * One request to the Ollama API (path such as "/api/generate").
     *
     * @param array<string, mixed>|null $json body to POST as JSON, or null for a GET
     * @return array{ok: bool, status: int, body: string, error: string, blocked: bool}
     */
    function ai_ollama_request(string $endpoint, string $path, ?array $json = null, int $timeout = 300): array
    {
        [$base, $err] = ai_ollama_base_url($endpoint);
        if ($base === null) {
            return ['ok' => false, 'status' => 0, 'body' => '', 'error' => $err, 'blocked' => true];
        }
        $allowPrivate = ai_ollama_allow_private();
        $prevGuard = $GLOBALS['OPNMGR_INTEGRATION_IP_GUARD'] ?? null;
        // Link-local (and with it the cloud metadata service) is refused even when private addresses are allowed.
        $GLOBALS['OPNMGR_INTEGRATION_IP_GUARD'] = static function (string $host, string $ip) use ($prevGuard): ?string {
            $why = integration_ip_block_reason($ip);
            if ($why !== null && (str_contains($why, 'link-local') || str_contains($why, 'metadata'))) {
                return "target address {$ip} is blocked ({$why})";
            }
            return is_callable($prevGuard) ? $prevGuard($host, $ip) : null;
        };
        try {
            $r = integration_http_request($base . $path, [
                'method'         => $json === null ? 'GET' : 'POST',
                'headers'        => ['Content-Type: application/json', 'Accept: application/json'],
                'body'           => $json === null ? null : json_encode($json),
                'timeout'        => $timeout,
                'allow_internal' => $allowPrivate,
                'max_bytes'      => 8 * 1024 * 1024,
            ]);
        } finally {
            if ($prevGuard === null) {
                unset($GLOBALS['OPNMGR_INTEGRATION_IP_GUARD']);
            } else {
                $GLOBALS['OPNMGR_INTEGRATION_IP_GUARD'] = $prevGuard;
            }
        }
        $error = $r['error'];
        if ($r['blocked'] && !$allowPrivate) {
            $error .= ' (an Ollama server on this machine or the LAN needs "Allow a private-network Ollama endpoint" on Settings > AI)';
        }
        if (!$r['ok'] && $error === '') {
            $error = 'HTTP ' . $r['status'];
        }
        return ['ok' => $r['ok'], 'status' => $r['status'], 'body' => $r['body'], 'error' => $r['ok'] ? '' : $error,
                'blocked' => $r['blocked']];
    }
}
