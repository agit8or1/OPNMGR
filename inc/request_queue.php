<?php
/**
 * What may travel through request_queue, the on-demand web proxy queue (firewall_proxy.php, proxy.php,
 * api/request_queue.php, handed to agents at check-in by agent_checkin.php).
 *
 * The proxy copied every browser header into the queue, the operator's manager session cookie and CSRF token
 * among them. Queued rows are handed to the firewall's agent at check-in and, until 3.122.x, could be read back
 * by any user with firewall.manage on that firewall (api/request_queue.php?action=poll_requests): a technician
 * could collect an administrator's session. Credentials of the manager never belong in a request to a firewall.
 *
 * @since security review 2026-12-15b
 */

if (!function_exists('request_queue_forwardable_headers')) {
    /**
     * The browser's request headers minus anything that authenticates the user to the manager, hop-by-hop headers
     * and the manager's own credential headers. Names are matched case-insensitively; values must be strings
     * without CR/LF.
     *
     * @param array<mixed> $headers name => value
     * @return array<string, string>
     */
    function request_queue_forwardable_headers(array $headers): array {
        $drop = ['cookie', 'cookie2', 'authorization', 'proxy-authorization', 'x-csrf-token', 'x-xsrf-token',
                 'host', 'connection', 'content-length', 'keep-alive', 'proxy-connection', 'te', 'trailer',
                 'transfer-encoding', 'upgrade', 'x-api-key', 'x-auth-token', 'x-forwarded-for', 'x-real-ip'];
        $out = [];
        foreach ($headers as $name => $value) {
            if (!is_string($name) || !is_scalar($value)) {
                continue;
            }
            $lower = strtolower(trim($name));
            if ($lower === '' || in_array($lower, $drop, true) || str_starts_with($lower, 'x-opnmgr-')
                || str_starts_with($lower, 'x-opnmanager-') || !preg_match('/^[A-Za-z0-9!#$%&\'*+.^_`|~-]+$/', $name)) {
                continue;
            }
            $value = (string)$value;
            if (preg_match('/[\r\n\0]/', $value)) {
                continue;
            }
            $out[$name] = $value;
        }
        return $out;
    }
}

if (!function_exists('request_queue_forwardable_headers_json')) {
    /** The same filter for a JSON-encoded header object as stored in request_queue.headers. Invalid JSON = {}. */
    function request_queue_forwardable_headers_json(?string $json): string {
        $h = json_decode((string)$json, true);
        $h = is_array($h) ? request_queue_forwardable_headers($h) : [];
        return $h ? (string)json_encode($h, JSON_UNESCAPED_SLASHES) : '{}';
    }
}

if (!function_exists('request_queue_response_headers')) {
    /**
     * Headers from a proxied firewall response that may be replayed on the manager's origin: never cookies (the
     * firewall must not set or overwrite the manager's session), never length/framing, never CR/LF.
     *
     * @param array<mixed> $headers
     * @return array<string, string>
     */
    function request_queue_response_headers(array $headers): array {
        $drop = ['set-cookie', 'set-cookie2', 'content-length', 'transfer-encoding', 'connection'];
        $out = [];
        foreach ($headers as $name => $value) {
            if (!is_string($name) || !is_scalar($value) || in_array(strtolower(trim($name)), $drop, true)
                || !preg_match('/^[A-Za-z0-9!#$%&\'*+.^_`|~-]+$/', $name) || preg_match('/[\r\n\0]/', (string)$value)) {
                continue;
            }
            $out[$name] = (string)$value;
        }
        return $out;
    }
}
