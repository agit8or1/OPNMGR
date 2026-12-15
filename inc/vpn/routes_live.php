<?php
/**
 * The live kernel routing table (vpn.ipv6_routes, agent 1.9.6, migration 0070).
 *
 * Agent 1.9.6 reports the firewall's kernel routing table, IPv4 and IPv6, in its check-in as health.routes:
 *
 *     {"collected_at": 1765800000, "source": "netstat-json", "hash": "<sha256>", "total": 42, "truncated": false,
 *      "routes": [{"af": 4, "dst": "default", "gw": "192.0.2.1", "flags": "UGS", "if": "igc0"},
 *                 {"af": 6, "dst": "fe80::%igc1/64", "gw": "link#2", "flags": "U", "if": "igc1"}, ...]}
 *
 * at most every ten minutes, or sooner when the table changes (its hash). Between reports the section is absent and
 * the stored table stays as it was.
 *
 * Ingestion never trusts the payload: every destination is parsed with vpn_net() (filter_var + inet_pton) and must be
 * of the family it claims, a zone ("%igc1") must look like an interface name, a gateway must be an address, a
 * link#N reference or a MAC address, flags and interface names must match a strict shape. Entries that fail are
 * counted and dropped, never stored. At most VPN_KROUTES_MAX entries are stored; a longer list is cut and marked as
 * truncated. A report with no valid entry (or no list at all) changes nothing.
 *
 * vpn_kroutes_compare() sets the live table beside the routes the configuration implies (vpn_routing_view()) and
 * flags the differences: a configured route the kernel does not have, a route a VPN should have installed that is
 * not there, or the kernel using another gateway or interface. It never concludes "missing" from a truncated table.
 *
 * The pfSense agent (1.0.x) does not report the table.
 *
 * @since vpn.ipv6_routes (agent 1.9.6)
 */

require_once __DIR__ . '/util.php';

if (!defined('VPN_KROUTES_MAX'))       { define('VPN_KROUTES_MAX', 2000); }
if (!defined('VPN_KROUTES_MIN_AGENT')) { define('VPN_KROUTES_MIN_AGENT', '1.9.6'); }
if (!defined('VPN_KROUTES_STALE_MIN')) { define('VPN_KROUTES_STALE_MIN', 30); }

if (!function_exists('vpn_kroute_entry')) {
    /**
     * One reported route, validated. Returns null when any field is unacceptable.
     * @return array{af:int,dst:string,gw:?string,gw_kind:string,flags:string,if:?string,scope:?string,host:bool}|null
     */
    function vpn_kroute_entry($e): ?array {
        if (!is_array($e)) { return null; }
        $af = $e['af'] ?? null;
        if (!in_array($af, [4, 6, '4', '6'], true)) { return null; }
        $af = (int)$af;

        $dst = $e['dst'] ?? null;
        if (!is_string($dst) || $dst === '' || strlen($dst) > 80) { return null; }
        $scope = null;
        if ($dst === 'default') {
            $dst = $af === 4 ? '0.0.0.0/0' : '::/0';
        } else {
            [$addr, $bits] = str_contains($dst, '/') ? explode('/', $dst, 2) : [$dst, null];
            if (str_contains($addr, '%')) {
                [$addr, $scope] = explode('%', $addr, 2);
                if ($af !== 6 || !preg_match('/^[A-Za-z0-9_.-]{1,32}$/', $scope)) { return null; }
            }
            if ($bits !== null && (!ctype_digit($bits) || strlen($bits) > 3)) { return null; }
            $n = vpn_net($addr . ($bits !== null ? '/' . $bits : ''));
            if ($n === null || $n['family'] !== $af) { return null; }
            $dst = $n['text'];
        }

        $gwRaw = $e['gw'] ?? '';
        if (!is_string($gwRaw) || strlen($gwRaw) > 80) { return null; }
        $gw = null; $kind = 'none';
        if ($gwRaw !== '') {
            if (preg_match('/^link#\d{1,6}$/', $gwRaw)) {
                $gw = $gwRaw; $kind = 'link';
            } elseif (preg_match('/^[0-9A-Fa-f]{1,2}(:[0-9A-Fa-f]{1,2}){5}$/', $gwRaw)) {
                $gw = strtolower($gwRaw); $kind = 'mac';
            } else {
                $ga = $gwRaw;
                if (str_contains($ga, '%')) {
                    [$ga, $gz] = explode('%', $ga, 2);
                    if (!preg_match('/^[A-Za-z0-9_.-]{1,32}$/', $gz)) { return null; }
                }
                $gw = vpn_ip_canon($ga);
                if ($gw === null) { return null; }
                $kind = 'ip';
            }
        }

        $flags = $e['flags'] ?? '';
        if (!is_string($flags) || !preg_match('/^[A-Za-z0-9]{0,16}$/', $flags)) { return null; }
        $if = $e['if'] ?? '';
        if (!is_string($if) || ($if !== '' && !preg_match('/^[A-Za-z0-9_.-]{1,32}$/', $if))) { return null; }

        $n = vpn_net($dst);
        return ['af' => $af, 'dst' => $dst, 'gw' => $gw, 'gw_kind' => $kind, 'flags' => $flags,
                'if' => $if !== '' ? $if : null, 'scope' => $scope, 'host' => $n['bits'] === ($af === 4 ? 32 : 128)];
    }
}

if (!function_exists('vpn_kroutes_normalise')) {
    /**
     * Validate a reported table. Null when it is malformed (nothing is replaced then).
     * @return array{collected_at:string, source:string, hash:?string, total:int, truncated:bool, rejected:int, routes:array}|null
     */
    function vpn_kroutes_normalise($report, ?int $now = null): ?array {
        $now = $now ?? time();
        if (!is_array($report) || !isset($report['routes']) || !is_array($report['routes'])
            || !array_is_list($report['routes']) || $report['routes'] === []) {
            return null;
        }
        $list = $report['routes'];
        $cut = count($list) > VPN_KROUTES_MAX;
        $routes = []; $rejected = 0;
        foreach (array_slice($list, 0, VPN_KROUTES_MAX) as $e) {
            $r = vpn_kroute_entry($e);
            if ($r === null) { $rejected++; continue; }
            $routes[] = $r;
        }
        if (!$routes) { return null; }

        $ts = $report['collected_at'] ?? null;
        $ts = (is_int($ts) || (is_string($ts) && ctype_digit($ts))) ? (int)$ts : null;
        if ($ts === null || $ts < 946684800 || $ts > $now + 86400) { $ts = $now; }

        $total = $report['total'] ?? null;
        $total = (is_int($total) || (is_string($total) && ctype_digit($total))) ? min((int)$total, 1000000) : 0;
        $total = max($total, count($list));
        $source = in_array($report['source'] ?? null, ['netstat-json', 'netstat-text'], true) ? $report['source'] : 'unknown';
        $hash = is_string($report['hash'] ?? null) && preg_match('/^[0-9a-f]{64}$/', $report['hash']) ? $report['hash'] : null;

        return ['collected_at' => date('Y-m-d H:i:s', $ts), 'source' => $source, 'hash' => $hash, 'total' => $total,
                'truncated' => $cut || !empty($report['truncated']) || $total > count($list), 'rejected' => $rejected,
                'routes' => $routes];
    }
}

if (!function_exists('health_ingest_routes')) {
    /** Replace a firewall's stored kernel routing table with a reported one. Returns the entries stored, 0 if malformed. */
    function health_ingest_routes(int $firewallId, array $report): int {
        $n = vpn_kroutes_normalise($report);
        if ($n === null) {
            error_log('OPNMGR: malformed routing table from firewall #' . $firewallId . ' ignored');
            return 0;
        }
        db()->prepare('INSERT INTO firewall_route_tables
                (firewall_id, collected_at, received_at, source, table_hash, total_reported, stored_count, truncated, rejected_count, routes)
            VALUES (?, ?, NOW(), ?, ?, ?, ?, ?, ?, ?)
            ON DUPLICATE KEY UPDATE collected_at = VALUES(collected_at), received_at = VALUES(received_at), source = VALUES(source),
                table_hash = VALUES(table_hash), total_reported = VALUES(total_reported), stored_count = VALUES(stored_count),
                truncated = VALUES(truncated), rejected_count = VALUES(rejected_count), routes = VALUES(routes)')
            ->execute([$firewallId, $n['collected_at'], $n['source'], $n['hash'], $n['total'], count($n['routes']),
                       $n['truncated'] ? 1 : 0, $n['rejected'], json_encode($n['routes'], JSON_UNESCAPED_SLASHES)]);
        return count($n['routes']);
    }
}

if (!function_exists('vpn_kroutes_for_firewall')) {
    /** The stored table of one firewall, or null when none was reported (or the table does not exist yet). */
    function vpn_kroutes_for_firewall(int $firewallId): ?array {
        try {
            $q = db()->prepare('SELECT * FROM firewall_route_tables WHERE firewall_id = ?');
            $q->execute([$firewallId]);
            $row = $q->fetch(PDO::FETCH_ASSOC);
        } catch (Throwable $e) {
            return null;
        }
        if (!$row) { return null; }
        $routes = json_decode((string)$row['routes'], true);
        // Stored rows were validated on the way in; re-validate anyway so a hand-edited row cannot reach the page raw.
        $clean = [];
        foreach (is_array($routes) ? $routes : [] as $r) {
            if (!is_array($r)) { continue; }
            $e = vpn_kroute_entry(['af' => $r['af'] ?? null, 'dst' => (($r['scope'] ?? null) !== null ? vpn_kroute_scoped($r) : ($r['dst'] ?? null)),
                                   'gw' => $r['gw'] ?? '', 'flags' => $r['flags'] ?? '', 'if' => $r['if'] ?? '']);
            if ($e !== null) { $clean[] = $e; }
        }
        $age = time() - (int)strtotime((string)$row['collected_at']);
        return ['collected_at' => $row['collected_at'], 'received_at' => $row['received_at'], 'source' => $row['source'],
                'total' => (int)$row['total_reported'], 'truncated' => (bool)$row['truncated'], 'rejected' => (int)$row['rejected_count'],
                'stale' => $age > VPN_KROUTES_STALE_MIN * 60, 'routes' => $clean];
    }
}

if (!function_exists('vpn_kroute_scoped')) {
    /** "fe80::/64" + scope "igc1" back to the "fe80::%igc1/64" form vpn_kroute_entry() accepts. */
    function vpn_kroute_scoped(array $r): ?string {
        $d = $r['dst'] ?? null;
        if (!is_string($d) || !str_contains($d, '/')) { return null; }
        [$a, $b] = explode('/', $d, 2);
        return $a . '%' . (string)$r['scope'] . '/' . $b;
    }
}

if (!function_exists('vpn_kroutes_not_reported_text')) {
    /** Why a firewall has no live table: its agent's version, or the pfSense agent. */
    function vpn_kroutes_not_reported_text(array $fw): string {
        if (($fw['agent_flavor'] ?? '') === 'pfsense-agent' || ($fw['platform_family'] ?? '') === 'pfsense') {
            return 'The live kernel routing table is not reported by the pfSense agent; everything below is derived from the stored configuration.';
        }
        $v = trim((string)($fw['agent_version'] ?? ''));
        if ($v !== '' && preg_match('/^\d+(\.\d+){1,3}$/', $v) && version_compare($v, VPN_KROUTES_MIN_AGENT, '>=')) {
            return 'Agent ' . $v . ' reports the kernel routing table, but none has arrived yet (it is sent every ten minutes, or when the table changes).';
        }
        return 'The live kernel routing table is not reported by this firewall\'s agent version ('
            . ($v !== '' ? $v : 'unknown') . '); agent ' . VPN_KROUTES_MIN_AGENT . ' or later reports it. '
            . 'Everything below is derived from the stored configuration.';
    }
}

if (!function_exists('vpn_kroutes_compare')) {
    /**
     * Compare the configured routes of a vpn_routing_view() with a live table (vpn_kroutes_for_firewall()).
     *
     * Each configured route gets a live status:
     *   present         the kernel has this exact prefix (on the expected interface / gateway when those are known)
     *   different       the kernel has the prefix, but through another gateway or interface
     *   covered         no route of its own, but a broader non-default kernel route covers it
     *   missing         the kernel does not have it (flagged)
     *   unknown         the table was cut short, so absence cannot be concluded
     *   policy          an IPsec selector: a kernel policy, not expected in the routing table
     *   absent          not installed by the configuration, and not in the kernel either (as expected)
     *   present_anyway  not installed by the configuration, but the kernel has it from somewhere else
     *
     * @return array{configured:array<int,array{status:string,note:?string}>, kernel:array, differences:array, counts:array}
     */
    function vpn_kroutes_compare(array $view, array $table): array {
        $idx = [];
        foreach ($table['routes'] as $i => $k) { $idx[$k['af'] . '|' . $k['dst']][] = $i; }
        $truncated = !empty($table['truncated']);
        $kRow = fn(array $k) => $k['dst'] . ($k['gw'] !== null ? ' via ' . $k['gw'] : '') . ($k['if'] !== null ? ' on ' . $k['if'] : '');
        $linkLocal = fn(?string $ip) => $ip !== null && vpn_net_contains('fe80::/10', $ip);
        $vpnSources = ['wireguard', 'openvpn'];
        $configured = []; $diff = []; $inConfig = [];

        foreach ($view['routes'] as $i => $r) {
            $dest = (string)$r['destination'];
            $st = ['status' => 'unknown', 'note' => null];
            if ($dest === '' || $dest[0] === '(') {
                $configured[$i] = ['status' => 'unknown', 'note' => 'the prefix is assigned at runtime; see the live table'];
                continue;
            }
            $key = $r['family'] . '|' . $dest;
            $hits = $idx[$key] ?? [];
            foreach ($hits as $h) { $inConfig[$h][] = $r['source']; }
            if ($r['installed'] === 'policy') {
                $configured[$i] = ['status' => 'policy', 'note' => 'IPsec policy: not expected in the routing table'];
                continue;
            }
            if (in_array($r['installed'], ['no', 'disabled'], true)) {
                $configured[$i] = $hits
                    ? ['status' => 'present_anyway', 'note' => 'in the kernel anyway: ' . $kRow($table['routes'][$hits[0]])]
                    : ['status' => 'absent', 'note' => null];
                continue;
            }
            if ($hits) {
                $dev = $r['device'] ?? null;
                $via = vpn_ip_canon($r['via'] ?? null);
                $best = null;
                foreach ($hits as $h) {
                    $k = $table['routes'][$h];
                    if ($dev === null || $k['if'] === null || $k['if'] === $dev) { $best = $k; break; }
                }
                if ($best === null) {
                    $k = $table['routes'][$hits[0]];
                    $st = ['status' => 'different', 'note' => sprintf('the kernel routes it on %s, the configuration on %s', $k['if'], $dev)];
                } elseif ($via !== null && $best['gw_kind'] === 'ip' && $best['gw'] !== $via && !$linkLocal($best['gw'])
                          && in_array($r['source'], ['default', 'static'], true) && $r['installed'] === 'yes') {
                    $st = ['status' => 'different', 'note' => sprintf('the kernel uses gateway %s, the configuration %s', $best['gw'], $via)];
                } else {
                    $st = ['status' => 'present', 'note' => 'kernel: ' . $kRow($best)];
                }
            } else {
                $cover = null;
                foreach ($table['routes'] as $k) {
                    if ($k['af'] !== $r['family'] || in_array($k['dst'], ['0.0.0.0/0', '::/0'], true) || !vpn_net_contains($k['dst'], $dest)) { continue; }
                    if ($cover === null || vpn_net($k['dst'])['bits'] > vpn_net($cover['dst'])['bits']) { $cover = $k; }
                }
                if ($cover !== null) {
                    $st = ['status' => 'covered', 'note' => 'no route of its own; covered by ' . $kRow($cover)];
                } elseif ($truncated) {
                    $st = ['status' => 'unknown', 'note' => 'not among the reported entries, but the table was cut short'];
                } elseif ($r['installed'] === 'unknown') {
                    $st = ['status' => 'missing', 'note' => 'the kernel has no ' . ($r['source'] === 'default' ? 'default route' : 'such route')];
                } else {
                    $st = ['status' => 'missing', 'note' => 'not in the kernel routing table'];
                }
            }
            $configured[$i] = $st;
            if (in_array($st['status'], ['missing', 'different'], true)) {
                $isVpn = in_array($r['source'], $vpnSources, true);
                $diff[] = ['kind' => $st['status'] === 'different' ? 'different_path' : ($isVpn ? 'vpn_route_missing' : 'configured_route_missing'),
                           'family' => $r['family'], 'destination' => $dest, 'source' => $r['source'], 'tunnel' => $r['tunnel'] ?? null,
                           'text' => ($st['status'] === 'different'
                                ? sprintf('%s (%s): %s', $dest, $r['source'], $st['note'])
                                : ($isVpn ? sprintf('%s should be routed into %s "%s" but is not in the kernel routing table', $dest, $r['source'] === 'wireguard' ? 'WireGuard' : 'OpenVPN', (string)($r['tunnel'] ?? ''))
                                          : sprintf('%s (%s route) is configured but not in the kernel routing table', $dest, $r['source'])))];
            }
        }

        $kernel = [];
        $counts = ['ipv4' => 0, 'ipv6' => 0];
        foreach ($table['routes'] as $i => $k) {
            $kernel[] = $k + ['in_config' => array_values(array_unique($inConfig[$i] ?? []))];
            $counts[$k['af'] === 6 ? 'ipv6' : 'ipv4']++;
        }
        return ['configured' => $configured, 'kernel' => $kernel, 'differences' => $diff, 'counts' => $counts];
    }
}
