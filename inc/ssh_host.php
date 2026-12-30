<?php
/**
 * Which address OPNManager uses to SSH to a firewall (3.108.2).
 *
 * Every SSH path used the WAN address only. A firewall whose WAN does not accept SSH from the manager but whose LAN
 * does - the manager sits on that firewall's LAN, as with the production data-centre firewall - could never be
 * reached: tunnels failed with "SSH command failed". Candidates are tried in order (WAN, LAN, the legacy ip_address,
 * hostname) and the first that accepts a TCP connection on port 22 within the timeout is used; the result is cached
 * per request. Nothing here authenticates or changes the firewall.
 */

if (!function_exists('firewall_ssh_candidates')) {
    /** @return string[] distinct, usable candidate hosts in order of preference */
    function firewall_ssh_candidates(array $fw): array {
        if (!array_key_exists('lan_ip', $fw) && !empty($fw['id'])) {
            $s = db()->prepare('SELECT lan_ip FROM firewalls WHERE id = ?');
            $s->execute([(int)$fw['id']]);
            $fw['lan_ip'] = $s->fetchColumn() ?: null;
        }
        $out = [];
        foreach ([$fw['wan_ip'] ?? null, $fw['lan_ip'] ?? null, $fw['ip_address'] ?? null, $fw['hostname'] ?? null] as $h) {
            $h = trim((string)$h);
            if ($h === '' || $h === '0.0.0.0' || in_array($h, $out, true)) {
                continue;
            }
            if (filter_var($h, FILTER_VALIDATE_IP) || preg_match('/^(?=.{1,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)*[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$/i', $h)) {
                $out[] = $h;
            }
        }
        return $out;
    }
}

if (!function_exists('firewall_ssh_host')) {
    /**
     * The first candidate accepting TCP on port 22, or the first candidate when none answers (so the caller's own
     * error reports the usual address). $probe is injectable for tests.
     */
    function firewall_ssh_host(array $fw, ?callable $probe = null, float $timeout = 2.0): string {
        static $cache = [];
        $cands = firewall_ssh_candidates($fw);
        if (!$cands) {
            return '';
        }
        $key = implode('|', $cands);
        if ($probe === null && isset($cache[$key])) {
            return $cache[$key];
        }
        $probe ??= function (string $host, float $t): bool {
            $c = @fsockopen($host, 22, $errno, $errstr, $t);
            if ($c) { fclose($c); return true; }
            return false;
        };
        $pick = $cands[0];
        foreach ($cands as $h) {
            if ($probe($h, $timeout)) { $pick = $h; break; }
        }
        if ($pick !== $cands[0]) {
            error_log("SSH to firewall " . ($fw['id'] ?? '?') . ": {$cands[0]} does not accept SSH; using {$pick}");
        }
        return $probe === null ? ($cache[$key] = $pick) : $pick;
    }
}

if (!function_exists('firewall_webgui_from_backup')) {
    /**
     * The web GUI's protocol and port from the newest verified configuration backup (3.139.0, pfSense: system/webgui).
     * The tunnel and its proxy speak HTTPS only to port 443 and HTTP to any other port, so the firewall's web_port is
     * derived from this instead of being typed in. null when there is no usable backup.
     *
     * @return array{protocol:string, port:int}|null
     */
    function firewall_webgui_from_backup(int $firewallId): ?array {
        require_once __DIR__ . '/policy/deploy.php';
        require_once __DIR__ . '/policy/access_lock.php';
        $base = policy_base_config($firewallId);
        if (!$base['ok']) {
            return null;
        }
        $doc = policy_dom_load($base['xml']);
        if (!$doc) {
            return null;
        }
        $x = new DOMXPath($doc);
        $proto = strtolower(trim((string)($x->query('/*/system/webgui/protocol')->item(0)?->textContent ?? '')));
        $port = trim((string)($x->query('/*/system/webgui/port')->item(0)?->textContent ?? ''));
        if (!in_array($proto, ['http', 'https'], true)) {
            return null;
        }
        $port = ctype_digit($port) && (int)$port > 0 && (int)$port < 65536 ? (int)$port : ($proto === 'https' ? 443 : 80);
        return ['protocol' => $proto, 'port' => $port];
    }
}
