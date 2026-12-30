<?php
/*
 * OPNManager agent for pfSense - telemetry collector.
 *
 * Prints one JSON object: the check-in payload minus identity fields, which
 * the shell loop adds. Read-only: nothing here writes configuration.
 *
 * Uses pfSense's own PHP includes (config.inc, gwlb.inc, service-utils.inc,
 * ipsec.inc, openvpn.inc) where they exist, and plain FreeBSD tools
 * otherwise. Every collector is independent: a failure omits that section
 * (meaning "unknown") rather than reporting it empty (meaning "none").
 *
 * Private keys and pre-shared secrets are never read. Certificates are parsed
 * from <crt> only; <prv> is not touched.
 *
 * Usage: /usr/local/bin/php -f opnmgr_collect.php [--platform-only]
 */

error_reporting(E_ERROR | E_PARSE);
ini_set('display_errors', '0');

$have_pfsense = @include_once('config.inc');
if ($have_pfsense) {
    @include_once('util.inc');
    @include_once('gwlb.inc');
    @include_once('service-utils.inc');
    @include_once('interfaces.inc');
}

function sh(string $cmd): string {
    $out = @shell_exec($cmd . ' 2>/dev/null');
    return is_string($out) ? trim($out) : '';
}

function cfg(string $path, $default = null) {
    if (function_exists('config_get_path')) {
        return config_get_path($path, $default);
    }
    global $config;
    $node = $config ?? [];
    foreach (explode('/', $path) as $k) {
        if (!is_array($node) || !array_key_exists($k, $node)) {
            return $default;
        }
        $node = $node[$k];
    }
    return $node;
}

// --- platform ---------------------------------------------------------------
function collect_platform(): array {
    $version = trim((string)@file_get_contents('/etc/version'));
    $patch = trim((string)@file_get_contents('/etc/version.patch'));
    if ($patch !== '' && $patch !== '0' && ctype_digit($patch)) {
        $version .= '-p' . $patch;
    }
    $globals = (string)@file_get_contents('/etc/inc/globals.inc');
    $restore = false;
    if (@include_once('config.lib.inc')) {
        $restore = function_exists('config_restore');
    }
    $pkgs = array_values(array_filter(explode("\n", sh("pkg query '%n-%v'")), function ($p) {
        return preg_match('/^(pfSense-|wireguard|strongswan|openvpn|frr|haproxy|nexus)/i', $p);
    }));
    return [
        'family'          => 'pfsense',
        'agent_flavor'    => 'pfsense-agent',
        'product_version' => $version,
        'base_version'    => sh('freebsd-version -u'),
        'config_version'  => (string)cfg('version', ''),
        'markers'         => [
            // Product evidence observed on this box, not assumed by the agent.
            'pfsense_globals'      => (bool)preg_match("/'xml_rootobj'\s*=>\s*'pfsense'/", $globals),
            'plus_globals'         => file_exists('/etc/inc/globals.plus.inc'),
            'opnsense_version_bin' => is_executable('/usr/local/sbin/opnsense-version'),
        ],
        'packages'        => array_slice($pkgs, 0, 80),
        'probes'          => [
            'php'                    => true,
            'pfssh'                  => is_executable('/usr/local/sbin/pfSsh.php'),
            'pfsense_config_restore' => $restore,
            'config_get_path'        => function_exists('config_get_path'),
            'wg'                     => is_executable('/usr/local/bin/wg'),
            'swanctl'                => is_executable('/usr/local/sbin/swanctl'),
            'openssl'                => is_executable('/usr/bin/openssl'),
            'daemon'                 => is_executable('/usr/sbin/daemon'),
            'configctl'              => is_executable('/usr/local/sbin/configctl'),
            // Recorded so the manager can say Nexus is present; OPNMGR does
            // not use the Nexus API (see docs/PLATFORMS.md).
            'netgate_nexus_pkg'      => (bool)preg_grep('/nexus/i', $pkgs),
        ],
    ];
}

// --- system -----------------------------------------------------------------
function dotted_mask(string $m): string {
    if (strpos($m, '0x') === 0) {
        $n = hexdec(substr($m, 2));
        return long2ip((int)$n);
    }
    return $m;
}

function collect_system(): array {
    $wan_if = sh("route -n get default | awk '/interface:/ {print \$2}'");
    $wan_ip = $wan_if !== '' ? sh("ifconfig " . escapeshellarg($wan_if) . " | awk '/inet /{print \$2; exit}'") : '';
    $wan_mask = $wan_if !== '' ? dotted_mask(sh("ifconfig " . escapeshellarg($wan_if) . " | awk '/inet /{print \$4; exit}'")) : '';
    $gw = sh("route -n get default | awk '/gateway:/ {print \$2}'");
    $dns = array_values(array_filter(array_map(function ($l) {
        return preg_match('/^nameserver\s+(\S+)/', $l, $m) ? $m[1] : null;
    }, @file('/etc/resolv.conf') ?: [])));

    // LAN: pfSense names it; no guessing from RFC1918 order.
    $lan_ip = (string)cfg('interfaces/lan/ipaddr', '');
    $lan_bits = (string)cfg('interfaces/lan/subnet', '');
    $lan_mask = $lan_network = '';
    if (!filter_var($lan_ip, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4)) {
        // A DHCP (or otherwise dynamic) LAN stores "dhcp", not an address: read the live address and prefix
        // length from the LAN's own interface, as the WAN does (found on the first real pfSense, 2.9.2).
        $lan_if = (string)cfg('interfaces/lan/if', '');
        if (preg_match('/^[a-z][a-z0-9_.]{0,15}$/', $lan_if)) {
            $lan_ip = sh("ifconfig " . escapeshellarg($lan_if) . " | awk '/inet /{print \$2; exit}'");
            $m = dotted_mask(sh("ifconfig " . escapeshellarg($lan_if) . " | awk '/inet /{print \$4; exit}'"));
            $lan_bits = filter_var($m, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4) ? (string)substr_count(decbin(ip2long($m)), '1') : '';
        }
    }
    if (filter_var($lan_ip, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4) && ctype_digit($lan_bits)) {
        $mask = $lan_bits === '0' ? 0 : (~0 << (32 - (int)$lan_bits)) & 0xFFFFFFFF;
        $lan_mask = long2ip($mask);
        $lan_network = long2ip(ip2long($lan_ip) & $mask);
    } else {
        $lan_ip = '';
    }

    $v6 = sh("ifconfig | awk '/inet6 / && \$2 !~ /^fe80|^::1/ {print \$2; exit}'");
    $load = preg_split('/\s+/', trim(sh('sysctl -n vm.loadavg'), '{} '));
    $physmem = (int)sh('sysctl -n hw.physmem');
    $pages = (int)sh('sysctl -n vm.stats.vm.v_active_count') + (int)sh('sysctl -n vm.stats.vm.v_inactive_count')
           + (int)sh('sysctl -n vm.stats.vm.v_laundry_count');
    $psize = (int)sh('sysctl -n hw.pagesize') ?: 4096;
    $total_mb = (int)($physmem / 1048576);
    $used_mb = (int)($pages * $psize / 1048576);
    $df = preg_split('/\s+/', sh('df -k / | tail -1'));

    return [
        'wan_ip' => $wan_ip, 'lan_ip' => $lan_ip, 'ipv6_address' => $v6,
        // Same key the OPNsense agent uses; the server stores it as the
        // product version for either platform.
        'opnsense_version' => trim((string)@file_get_contents('/etc/version')),
        'uptime' => sh("uptime | sed 's/.*up //; s/,.*//'"),
        'hostname' => sh('hostname'),
        'wan_interfaces' => $wan_if, 'wan_groups' => '',
        'wan_netmask' => $wan_mask, 'wan_gateway' => $gw,
        'wan_dns_primary' => $dns[0] ?? '', 'wan_dns_secondary' => $dns[1] ?? '',
        'lan_netmask' => $lan_mask, 'lan_network' => $lan_network,
        'system_stats' => [
            'cpu_load_1min' => (float)($load[0] ?? 0), 'cpu_load_5min' => (float)($load[1] ?? 0),
            'cpu_load_15min' => (float)($load[2] ?? 0),
            'memory_total_mb' => $total_mb, 'memory_used_mb' => $used_mb,
            'memory_percent' => $total_mb > 0 ? (int)($used_mb * 100 / $total_mb) : 0,
            'disk_total_gb' => (int)(((int)($df[1] ?? 0)) / 1048576),
            'disk_used_gb' => (int)(((int)($df[2] ?? 0)) / 1048576),
            'disk_percent' => (int)rtrim($df[4] ?? '0', '%'),
        ],
        'traffic_stats' => collect_traffic($wan_if),
    ];
}

function collect_traffic(string $if): array {
    if ($if === '') {
        return ['interface' => 'unknown', 'bytes_in' => 0, 'bytes_out' => 0, 'packets_in' => 0, 'packets_out' => 0];
    }
    $line = sh("netstat -ibn -I " . escapeshellarg($if) . " | awk '/<Link/ {print; exit}'");
    $f = preg_split('/\s+/', $line);
    return [
        'interface' => $if,
        'bytes_in' => (int)($f[7] ?? 0), 'bytes_out' => (int)($f[10] ?? 0),
        'packets_in' => (int)($f[4] ?? 0), 'packets_out' => (int)($f[8] ?? 0),
    ];
}

// --- health -----------------------------------------------------------------
function num($v) {
    return preg_match('/[-+]?\d*\.?\d+/', (string)$v, $m) ? (float)$m[0] : null;
}

function collect_gateways(): ?array {
    if (!function_exists('return_gateways_status')) {
        return null;
    }
    $status = return_gateways_status(true);
    $defs = function_exists('return_gateways_array') ? return_gateways_array() : [];
    if (!is_array($status)) {
        return null;
    }
    $rows = [];
    foreach ($status as $name => $gw) {
        $def = $defs[$name] ?? [];
        $s = strtolower((string)($gw['status'] ?? 'unknown'));
        $rows[] = [
            'name' => substr((string)$name, 0, 64),
            'interface' => substr((string)($def['interface'] ?? ''), 0, 64) ?: null,
            'address' => substr((string)($def['gateway'] ?? ''), 0, 45) ?: null,
            'monitor' => substr((string)($gw['monitorip'] ?? ''), 0, 45) ?: null,
            // pfSense: none = online, down, loss, delay, highloss, highdelay.
            'status' => $s === 'none' ? 'online' : $s,
            'latency_ms' => num($gw['delay'] ?? null),
            'stddev_ms' => num($gw['stddev'] ?? null),
            'loss_percent' => num($gw['loss'] ?? null),
            'is_default' => !empty($def['isdefaultgw']),
            'priority' => null,
        ];
    }
    return $rows;
}

function collect_services(): ?array {
    if (!function_exists('get_services') || !function_exists('get_service_status')) {
        return null;
    }
    $out = [];
    foreach (get_services() as $svc) {
        if (empty($svc['name'])) {
            continue;
        }
        $name = substr((string)$svc['name'], 0, 64);
        $running = (bool)get_service_status($svc);
        if (isset($out[$name])) {
            $out[$name]['running'] = $out[$name]['running'] && $running;
            continue;
        }
        $out[$name] = ['name' => $name, 'description' => substr((string)($svc['description'] ?? ''), 0, 128) ?: null,
                       'running' => $running, 'enabled' => true];
    }
    ksort($out);
    return array_values($out);
}

function collect_vpn(): array {
    $tunnels = [];
    // WireGuard: same dump format as on OPNsense.
    if (is_executable('/usr/local/bin/wg')) {
        foreach (explode("\n", sh('/usr/local/bin/wg show all dump')) as $line) {
            $p = explode("\t", $line);
            if (count($p) < 9) {
                continue;
            }
            [$iface, $pub, , $endpoint, $allowed, $hs, $rx, $tx] = $p;
            $hs = (int)$hs;
            $tunnels[] = [
                'type' => 'wireguard', 'name' => $iface . ':' . substr($pub, 0, 12),
                'peer' => substr($pub, 0, 44), 'endpoint' => $endpoint !== '(none)' ? $endpoint : null,
                'allowed_ips' => $allowed !== '(none)' ? $allowed : null,
                'status' => ($hs && time() - $hs < 180) ? 'up' : 'down',
                'latest_handshake' => $hs ?: null,
                'rx_bytes' => ctype_digit($rx) ? (int)$rx : null, 'tx_bytes' => ctype_digit($tx) ? (int)$tx : null,
            ];
        }
    }
    // IPsec through pfSense's own vici wrapper.
    if (@include_once('ipsec.inc')) {
        if (function_exists('ipsec_list_sa')) {
            foreach ((array)ipsec_list_sa() as $con => $sa) {
                $tunnels[] = [
                    'type' => 'ipsec', 'name' => substr((string)$con, 0, 128),
                    'status' => strtoupper((string)($sa['state'] ?? '')) === 'ESTABLISHED' ? 'up' : 'down',
                    'peer' => substr((string)($sa['remote-host'] ?? ''), 0, 255) ?: null,
                ];
            }
        }
    }
    // OpenVPN instances.
    if (@include_once('openvpn.inc')) {
        foreach (['openvpn_get_active_servers', 'openvpn_get_active_clients'] as $fn) {
            if (!function_exists($fn)) {
                continue;
            }
            foreach ((array)$fn() as $inst) {
                $tunnels[] = [
                    'type' => 'openvpn',
                    'name' => substr((string)($inst['name'] ?? ($inst['vpnid'] ?? 'openvpn')), 0, 128),
                    'status' => (isset($inst['status']) ? strtolower((string)$inst['status']) === 'up'
                                 : !empty($inst['conns'])) ? 'up' : 'down',
                    'peer' => substr((string)($inst['remote_host'] ?? ''), 0, 255) ?: null,
                ];
            }
        }
    }
    return $tunnels;
}

function collect_carp(): ?array {
    $out = sh('ifconfig');
    if ($out === '') {
        return null;
    }
    $vhids = [];
    $iface = null;
    foreach (explode("\n", $out) as $line) {
        if ($line !== '' && !ctype_space($line[0])) {
            $iface = strtok($line, ':');
            continue;
        }
        if (preg_match('/carp:\s+(\w+)\s+vhid\s+(\d+)(?:\s+advbase\s+(\d+))?(?:\s+advskew\s+(\d+))?/', $line, $m)) {
            $vhids[] = ['vhid' => $m[2], 'state' => strtoupper($m[1]), 'interface' => $iface,
                        'advbase' => isset($m[3]) ? (int)$m[3] : null, 'advskew' => isset($m[4]) ? (int)$m[4] : null];
        }
    }
    $carp = ['vhids' => $vhids];
    $peer = (string)cfg('hasync/synchronizetoip', '');
    if ($peer !== '') {
        $carp['peer_host'] = substr($peer, 0, 255);
    }
    return $carp;
}

function collect_certificates(): ?array {
    $certs = cfg('cert', null);
    $cas = cfg('ca', null);
    if ($certs === null && $cas === null) {
        return null;
    }
    $webref = (string)cfg('system/webgui/ssl-certref', '');
    $out = [];
    foreach ([['certificate', (array)$certs], ['ca', (array)$cas]] as [$type, $list]) {
        foreach ($list as $c) {
            if (!is_array($c) || empty($c['refid'])) {
                continue;
            }
            // PUBLIC certificate only. $c['prv'] is never read.
            $parsed = !empty($c['crt']) && function_exists('openssl_x509_parse')
                ? @openssl_x509_parse(base64_decode((string)$c['crt'])) : false;
            $row = ['refid' => substr($c['refid'], 0, 64), 'name' => substr((string)($c['descr'] ?? ''), 0, 255) ?: null,
                    'type' => $type, 'in_use' => $c['refid'] === $webref ? 'yes' : 'no'];
            if (is_array($parsed)) {
                $row['issuer'] = substr((string)($parsed['issuer']['CN'] ?? ''), 0, 255) ?: null;
                $row['subject'] = substr((string)($parsed['subject']['CN'] ?? ''), 0, 255) ?: null;
                $row['not_before'] = $parsed['validFrom_time_t'] ?? null;
                $row['not_after'] = $parsed['validTo_time_t'] ?? null;
            }
            $out[] = $row;
        }
    }
    return $out;
}

// --- vulnerable packages (pfSense agent 1.0.3) -----------------------------------
// pkg audit (FreeBSD VuXML, the same check as pfSense's own "pkg audit") downloads the database and takes seconds to
// minutes, so it never runs inside a check-in: a detached job refreshes a cache at most every six hours (retried
// after an hour when it fails), and each check-in reports what the cache holds, in the OPNsense agent's
// health.vulns format. No cache yet means "unknown" (section omitted). A failed audit never replaces a good one.
function audit_cache_file(): string {
    $f = getenv('OPNMGR_AUDIT_FILE');
    return is_string($f) && $f !== '' ? $f : '/var/db/opnmgr/pkg_audit.json';
}

function audit_refresh_due(string $file, int $now): bool {
    $fresh = is_file($file) && $now - (int)filemtime($file) < 21600;
    $tried = is_file($file . '.attempt') && $now - (int)filemtime($file . '.attempt') < 3600;
    return !$fresh && !$tried;
}

function audit_start_refresh(string $file): void {
    $dir = dirname($file);
    if (!is_dir($dir)) {
        @mkdir($dir, 0700, true);
    }
    @touch($file . '.attempt');
    $tmp = $file . '.tmp';
    $job = 'pkg audit -F -q --raw=json > ' . escapeshellarg($tmp) . ' 2>/dev/null; '
         . 'if grep -q pkg_count ' . escapeshellarg($tmp) . '; then mv -f ' . escapeshellarg($tmp) . ' ' . escapeshellarg($file)
         . '; else rm -f ' . escapeshellarg($tmp) . '; fi';
    // daemon(8) detaches the job from the check-in, which returns at once.
    sh('daemon -f /bin/sh -c ' . escapeshellarg($job) . ' >/dev/null');
}

/** pkg audit --raw=json output -> the check-in's package list; null when it is not an audit report. */
function audit_parse(string $text): ?array {
    $start = strpos($text, '{');
    $data = $start === false ? null : json_decode(substr($text, $start), true);
    if (!is_array($data) || !array_key_exists('pkg_count', $data)) {
        return null;
    }
    $pkgs = $data['packages'] ?? [];
    if (!is_array($pkgs)) {
        return null;
    }
    ksort($pkgs);
    $out = [];
    foreach ($pkgs as $name => $info) {
        if (!is_array($info)) {
            continue;
        }
        $issues = [];
        foreach (array_slice((array)($info['issues'] ?? []), 0, 25) as $i) {
            if (!is_array($i)) {
                continue;
            }
            $issues[] = ['description' => substr((string)($i['description'] ?? ''), 0, 300),
                         'cves' => array_values(array_filter((array)($i['cve'] ?? []), 'is_string')),
                         'url' => is_string($i['url'] ?? null) ? $i['url'] : null,
                         'affected' => array_values(array_filter((array)($i['Affected versions'] ?? []), 'is_string'))];
        }
        $out[] = ['name' => substr((string)$name, 0, 80), 'version' => is_string($info['version'] ?? null) ? substr($info['version'], 0, 60) : '',
                  'issues' => $issues];
        if (count($out) >= 200) {
            break;
        }
    }
    return $out;
}

function collect_vulns(): ?array {
    $file = audit_cache_file();
    if (getenv('OPNMGR_AUDIT_NO_REFRESH') !== '1' && audit_refresh_due($file, time())) {
        audit_start_refresh($file);
    }
    clearstatcache();
    if (!is_file($file)) {
        return null;
    }
    $packages = audit_parse((string)@file_get_contents($file));
    if ($packages === null) {
        return null;
    }
    return ['checked_at' => (int)filemtime($file), 'source' => 'pkg-audit', 'packages' => $packages];
}

// --- CPU, resolver, package and firmware updates (pfSense agent 1.0.4) ---------
// Found missing on the first real pfSense (CE 2.9.2): the manager showed no CPU, no DNS health, no package updates and
// no firmware update status, because this collector never sent the sections the OPNsense agent sends
// (health.cpu, health.dns, health.packages; top-level updates_available / available_version / updates_checked_at).
// Same formats as the OPNsense agent (plugin/.../health_collect.py, agent.sh).

function state_dir(): string {
    $d = getenv('OPNMGR_STATE_DIR');
    $d = is_string($d) && $d !== '' ? $d : '/var/db/opnmgr';
    if (!is_dir($d)) {
        @mkdir($d, 0700, true);
    }
    return $d;
}

/** kern.cp_time: cumulative ticks user, nice, system, interrupt, idle (all CPUs). */
function cp_time(): ?array {
    $parts = preg_split('/\s+/', sh('sysctl -n kern.cp_time'));
    $parts = array_values(array_filter($parts, 'ctype_digit'));
    return count($parts) === 5 ? array_map('intval', $parts) : null;
}

function cpu_busy_percent(?array $prev, ?array $cur): ?float {
    if (!$prev || !$cur || count($prev) !== 5 || count($cur) !== 5) {
        return null;
    }
    $delta = [];
    foreach ($cur as $i => $v) {
        $delta[] = $v - $prev[$i];
    }
    $total = array_sum($delta);
    if ($total <= 0 || min($delta) < 0) {
        return null;
    }
    return round(100.0 * ($total - $delta[4]) / $total, 1);
}

/** Utilisation since the previous check-in (the load average is not utilisation); a 1 s sample on the first run. */
function collect_cpu(): ?array {
    $cur = cp_time();
    if ($cur === null) {
        return null;
    }
    $file = state_dir() . '/cpu_state.json';
    $st = json_decode((string)@file_get_contents($file), true) ?: [];
    $pct = cpu_busy_percent(is_array($st['cp_time'] ?? null) ? $st['cp_time'] : null, $cur);
    if ($pct === null) {
        sleep(1);
        $later = cp_time();
        $pct = cpu_busy_percent($cur, $later);
        $cur = $later ?? $cur;
    }
    $cores = (int)sh('sysctl -n hw.ncpu');
    @file_put_contents($file, json_encode(['cp_time' => $cur]));
    return $pct === null ? null : ['percent' => $pct, 'cores' => $cores > 0 ? $cores : null];
}

/** Can the firewall's own resolver (127.0.0.1) answer? Two well-known names, timed with drill. */
function collect_dns(): ?array {
    if (sh('command -v drill') === '') {
        return null;
    }
    $checks = [];
    foreach (['www.netgate.com', 'pkg.pfsense.org'] as $name) {
        $out = sh('drill @127.0.0.1 ' . escapeshellarg($name) . ' A');
        $rcode = preg_match('/rcode:\s*([A-Z]+)/', $out, $m) ? $m[1] : null;
        $ms = preg_match('/Query time:\s*(\d+)\s*msec/', $out, $m) ? (int)$m[1] : null;
        $checks[] = ['name' => $name, 'rcode' => $rcode, 'ms' => $ms, 'ok' => $rcode === 'NOERROR'];
    }
    $okMs = array_values(array_filter(array_map(fn($c) => $c['ok'] ? $c['ms'] : null, $checks), fn($v) => $v !== null));
    return ['resolver' => '127.0.0.1', 'ok' => (bool)array_filter($checks, fn($c) => $c['ok']), 'ms' => $okMs ? min($okMs) : null, 'checks' => $checks];
}

/**
 * A slow command refreshed in the background into $file (at most every six hours, retried after an hour), kept only
 * when its output contains $mustMatch, so a failed run (no network) never replaces a good result.
 */
function bg_refresh(string $file, string $command, string $mustMatch): void {
    $now = time();
    $fresh = is_file($file) && $now - (int)filemtime($file) < 21600;
    $tried = is_file($file . '.attempt') && $now - (int)filemtime($file . '.attempt') < 3600;
    if ($fresh || $tried || getenv('OPNMGR_NO_BG_REFRESH') === '1') {
        return;
    }
    if (!@touch($file . '.attempt')) {
        return;   // no writable state directory: a result could not be kept, so do not start the job
    }
    $tmp = $file . '.tmp';
    $job = $command . ' > ' . escapeshellarg($tmp) . ' 2>&1; '
         . 'if grep -Eq ' . escapeshellarg($mustMatch) . ' ' . escapeshellarg($tmp) . '; then mv -f ' . escapeshellarg($tmp) . ' ' . escapeshellarg($file)
         . '; else rm -f ' . escapeshellarg($tmp) . '; fi';
    sh('daemon -f /bin/sh -c ' . escapeshellarg($job) . ' >/dev/null');
}

/** "\tname: 1.0 -> 1.1" lines under "to be UPGRADED" in pkg upgrade -n output. */
function parse_pkg_upgrade(string $out): array {
    $pkgs = [];
    $section = false;
    foreach (preg_split('/\r?\n/', $out) as $line) {
        if (preg_match('/^\s*Installed packages to be UPGRADED/', $line)) {
            $section = true;
            continue;
        }
        if ($section) {
            if (preg_match('/^\s+([A-Za-z0-9_.+@-]+):\s+(\S+)\s+->\s+(\S+)/', $line, $m)) {
                $pkgs[] = ['name' => substr($m[1], 0, 80), 'from' => substr($m[2], 0, 40), 'to' => substr($m[3], 0, 40)];
            } elseif (trim($line) === '' || !preg_match('/^\s/', $line)) {
                $section = false;
            }
        }
    }
    return array_slice($pkgs, 0, 300);
}

function collect_packages(): ?array {
    $file = state_dir() . '/pkg_upgrade.txt';
    bg_refresh($file, 'pkg upgrade -n', 'to be UPGRADED|up to date|Your packages are up to date');
    clearstatcache();
    if (!is_file($file)) {
        return null;
    }
    return ['checked_at' => (int)filemtime($file), 'source' => 'pkg', 'packages' => parse_pkg_upgrade((string)@file_get_contents($file))];
}

/**
 * pfSense-upgrade -c, cached: the update status the manager shows. Unknown output (no network, repository errors)
 * reports nothing, so the manager keeps "unknown" rather than "up to date".
 *
 * @return array{updates_available:bool, available_version:string, updates_checked_at:int}|null
 */
function parse_firmware_check(string $out, string $current): ?array {
    if (preg_match('/\b(\d+\.\d+(?:\.\d+)?(?:[-_.][A-Za-z0-9]+)*)\s+version of pfSense is available/i', $out, $m)
        || preg_match('/new version[^0-9]*(\d+\.\d+(?:\.\d+)?(?:[-_.][A-Za-z0-9]+)*)\s+is available/i', $out, $m)) {
        return ['updates_available' => true, 'available_version' => substr($m[1], 0, 40)];
    }
    if (preg_match('/your system is up to date/i', $out)) {
        return ['updates_available' => false, 'available_version' => $current];
    }
    return null;
}

function collect_firmware_updates(string $current): ?array {
    $file = state_dir() . '/firmware_check.txt';
    bg_refresh($file, '/usr/local/sbin/pfSense-upgrade -c', 'is available|up to date');
    clearstatcache();
    if (!is_file($file)) {
        return null;
    }
    $r = parse_firmware_check((string)@file_get_contents($file), $current);
    return $r === null ? null : $r + ['updates_checked_at' => (int)filemtime($file)];
}

// --- per-rule counters (manager roadmap rules.usage) -------------------------
// Written and tested with the manager (tests/rule_usage_test.php); NOT released: no agent version carries it yet.
// pfctl -vvsr prints each loaded rule ("@N ...", with pfSense's "ridentifier <tracker>") followed by
// "[ Evaluations: E Packets: P Bytes: B States: S ]". A rule on several interfaces or both address families is
// several pf rules with one tracker: their counters are summed. Rules without a tracker are reported by label only,
// and the manager attributes a label only when it proves exactly one rule (inc/rule_usage.php).

function parse_rule_counters(string $text): array {
    $totals = [];
    $current = null;
    foreach (preg_split('/\r?\n/', $text) as $line) {
        if (strncmp($line, '@', 1) === 0) {
            $current = null;
            if (preg_match('/\bridentifier\s+(\d{1,20})\b/', $line, $m)) {
                $current = 'tracker|' . $m[1];
            } elseif (preg_match('/label "([^"]{1,128})"/', $line, $m)) {
                $current = preg_match('/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i', $m[1]) ? 'uuid|' . strtolower($m[1]) : 'label|' . $m[1];
            }
            continue;
        }
        if ($current !== null && preg_match('/Packets:\s*(\d+)\s+Bytes:\s*(\d+)/', $line, $c)) {
            $totals[$current] = [($totals[$current][0] ?? 0) + (int)$c[1], ($totals[$current][1] ?? 0) + (int)$c[2]];
            $current = null;
        }
    }
    $out = [];
    foreach ($totals as $k => [$p, $b]) {
        [$kind, $v] = explode('|', $k, 2);
        $out[] = [$kind => $v, 'packets' => $p, 'bytes' => $b];
    }
    return array_slice($out, 0, 5000);
}

function collect_rule_counters(): ?array {
    $text = sh('pfctl -vvsr');
    if ($text === '') {
        return null;
    }
    $boot = preg_match('/sec\s*=\s*(\d+)/', sh('sysctl -n kern.boottime'), $m) ? (int)$m[1] : null;
    $loaded = @filemtime('/tmp/rules.debug');
    return ['source' => 'pf_counters', 'agent_time' => time(), 'boot_time' => $boot,
            'ruleset_loaded_at' => $loaded === false ? null : (int)$loaded, 'counter_bits' => 64,
            'rules' => parse_rule_counters($text)];
}

// --- main -------------------------------------------------------------------
$payload = ['platform' => collect_platform()];
if (!in_array('--platform-only', $argv ?? [], true)) {
    $payload = array_merge(collect_system(), $payload);
    $health = [];
    foreach (['gateways' => 'collect_gateways', 'vpn' => 'collect_vpn', 'carp' => 'collect_carp',
              'services' => 'collect_services', 'certificates' => 'collect_certificates', 'vulns' => 'collect_vulns',
              'cpu' => 'collect_cpu', 'dns' => 'collect_dns', 'packages' => 'collect_packages',
              'rule_counters' => 'collect_rule_counters'] as $k => $fn) {
        try {
            $v = $fn();
        } catch (Throwable $e) {
            $v = null;
        }
        if ($v !== null) {
            $health[$k] = $v;
        }
    }
    $payload['health'] = $health;
    try {
        $fwu = collect_firmware_updates((string)($payload['opnsense_version'] ?? ''));
    } catch (Throwable $e) {
        $fwu = null;
    }
    if ($fwu !== null) {
        $payload += $fwu;
    }
}
echo json_encode($payload, JSON_UNESCAPED_SLASHES), "\n";
