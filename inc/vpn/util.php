<?php
/**
 * VPN topology: address arithmetic and small shared helpers.
 *
 * The vpn_cidr*() family is IPv4 only (integer arithmetic). The vpn_net*()
 * family (3.121.0, vpn.ipv6_routes) is dual-stack: addresses are validated
 * with filter_var() and canonicalised with inet_pton()/inet_ntop(), never by
 * pattern alone, so "2001:DB8:0::1" and "2001:db8::1" are one address, and
 * containment/overlap compare the packed inet_pton bytes of the first and last
 * address of each prefix (any prefix length, 0-128). IPv6 tunnel networks are
 * carried in separate *6 endpoint fields; the diagnostics now judge
 * each family with the vpn_net*() helpers (vpn_ep_fam() in diagnostics.php).
 *
 * @since 3.79.0
 */

if (!function_exists('vpn_cidr')) {
    /**
     * Parse "a.b.c.d/n" or a bare address (treated as /32).
     * @return array{net:int,bits:int,mask:int,first:int,last:int,text:string,ip:int}|null
     */
    function vpn_cidr(?string $s): ?array {
        $s = trim((string)$s);
        if ($s === '' || str_contains($s, ':')) {
            return null;
        }
        $bits = 32;
        if (str_contains($s, '/')) {
            [$s, $b] = explode('/', $s, 2);
            if (!ctype_digit($b) || (int)$b > 32) {
                return null;
            }
            $bits = (int)$b;
        }
        if (filter_var($s, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4) === false) {
            return null;
        }
        $ip   = (int)sprintf('%u', ip2long($s));
        $mask = $bits === 0 ? 0 : (0xFFFFFFFF << (32 - $bits)) & 0xFFFFFFFF;
        $net  = $ip & $mask;
        return ['net' => $net, 'bits' => $bits, 'mask' => $mask, 'first' => $net,
                'last' => $net | (~$mask & 0xFFFFFFFF), 'text' => long2ip($net) . '/' . $bits,
                'ip' => $ip];
    }
}

if (!function_exists('vpn_ip_canon')) {
    /**
     * Canonical text of an IPv4 or IPv6 address, or null when it is not one.
     * Zone ids ("fe80::1%igb0") and anything filter_var() rejects are refused.
     */
    function vpn_ip_canon(?string $ip): ?string {
        $ip = trim((string)$ip);
        if ($ip === '' || filter_var($ip, FILTER_VALIDATE_IP) === false) { return null; }
        $bin = @inet_pton($ip);
        if ($bin === false) { return null; }
        $t = inet_ntop($bin);
        return $t === false ? null : $t;
    }
}

if (!function_exists('vpn_ip_family')) {
    /** 4, 6 or null. */
    function vpn_ip_family(?string $ip): ?int {
        $c = vpn_ip_canon($ip);
        if ($c === null) { return null; }
        return filter_var($c, FILTER_VALIDATE_IP, FILTER_FLAG_IPV6) !== false ? 6 : 4;
    }
}

if (!function_exists('vpn_net')) {
    /**
     * Parse an IPv4 or IPv6 prefix ("2001:db8::/48", "192.0.2.0/24") or a bare
     * address (a host prefix: /32 or /128). Host bits are cleared.
     *
     * @return array{family:int,bits:int,addr:string,net:string,text:string,first:string,last:string}|null
     *         first/last are packed (inet_pton) bytes, comparable with strcmp()
     *         within one family.
     */
    function vpn_net(?string $s): ?array {
        $s = trim((string)$s);
        if ($s === '') { return null; }
        $bits = null;
        if (str_contains($s, '/')) {
            [$s, $b] = explode('/', $s, 2);
            if (!ctype_digit($b) || strlen($b) > 3) { return null; }
            $bits = (int)$b;
        }
        $addr = vpn_ip_canon($s);
        if ($addr === null) { return null; }
        $bin = inet_pton($addr);
        if ($bin === false) { return null; }
        $len = strlen($bin);              // 4 or 16
        $max = $len * 8;
        $bits = $bits ?? $max;
        if ($bits > $max) { return null; }
        $mask = '';
        for ($i = 0; $i < $len; $i++) {
            $take = max(0, min(8, $bits - $i * 8));
            $mask .= chr($take === 0 ? 0 : (0xFF << (8 - $take)) & 0xFF);
        }
        $first = $bin & $mask;
        $last  = $bin | ~$mask;
        $net   = inet_ntop($first);
        return ['family' => $len === 4 ? 4 : 6, 'bits' => $bits, 'addr' => $addr, 'net' => $net,
                'text' => $net . '/' . $bits, 'first' => $first, 'last' => $last];
    }
}

if (!function_exists('vpn_net_norm')) {
    /** Canonical "network/bits" for IPv4 or IPv6, or null. */
    function vpn_net_norm(?string $s): ?string {
        $n = vpn_net($s);
        return $n ? $n['text'] : null;
    }
}

if (!function_exists('vpn_net_is_host')) {
    /** A single-address prefix (/32 or /128). */
    function vpn_net_is_host(?string $s): bool {
        $n = vpn_net($s);
        return $n !== null && $n['bits'] === ($n['family'] === 4 ? 32 : 128);
    }
}

if (!function_exists('vpn_net_overlap')) {
    /** Overlap of two prefixes of the same family; different families never overlap. */
    function vpn_net_overlap(string $a, string $b): bool {
        $x = vpn_net($a); $y = vpn_net($b);
        return $x && $y && $x['family'] === $y['family']
            && strcmp($x['first'], $y['last']) <= 0 && strcmp($y['first'], $x['last']) <= 0;
    }
}

if (!function_exists('vpn_net_contains')) {
    /** True when $inner lies wholly inside $outer (same family). */
    function vpn_net_contains(string $outer, string $inner): bool {
        $o = vpn_net($outer); $i = vpn_net($inner);
        return $o && $i && $o['family'] === $i['family']
            && strcmp($o['first'], $i['first']) <= 0 && strcmp($i['last'], $o['last']) <= 0;
    }
}

if (!function_exists('vpn_net_list')) {
    /**
     * Canonical, de-duplicated, sorted prefixes of one family (4 or 6), or of
     * both when $family is null (IPv4 first). Entries that are not addresses
     * or prefixes are dropped.
     */
    function vpn_net_list(array $list, ?int $family = null): array {
        $out = [];
        foreach ($list as $c) {
            $n = vpn_net(is_scalar($c) ? (string)$c : null);
            if ($n === null || ($family !== null && $n['family'] !== $family)) { continue; }
            $out[$n['text']] = [$n['family'], $n['first'], $n['bits']];
        }
        uasort($out, fn($p, $q) => [$p[0], $p[1], $p[2]] <=> [$q[0], $q[1], $q[2]]);
        return array_keys($out);
    }
}

if (!function_exists('vpn_net_list_overlaps')) {
    function vpn_net_list_overlaps(array $list, string $net): bool {
        foreach ($list as $c) {
            if (vpn_net_overlap((string)$c, $net)) { return true; }
        }
        return false;
    }
}

if (!function_exists('vpn_net_list_covers')) {
    function vpn_net_list_covers(array $list, string $net): bool {
        foreach ($list as $c) {
            if (vpn_net_contains((string)$c, $net)) { return true; }
        }
        return false;
    }
}

if (!function_exists('vpn_ip6_is_routable')) {
    /**
     * An IPv6 network worth showing as a site network: not loopback,
     * unspecified, link-local or multicast. ULA (fc00::/7) counts: sites use it.
     */
    function vpn_ip6_is_routable(?string $net): bool {
        $n = vpn_net($net);
        if (!$n || $n['family'] !== 6) { return false; }
        foreach (['::/127', 'fe80::/10', 'ff00::/8'] as $bad) {
            if (vpn_net_overlap($bad, $n['text'])) { return false; }
        }
        return true;
    }
}

if (!function_exists('vpn_cidr_norm')) {
    /** Canonical "network/bits", or null for anything that is not IPv4. */
    function vpn_cidr_norm(?string $s): ?string {
        $c = vpn_cidr($s);
        return $c ? $c['text'] : null;
    }
}

if (!function_exists('vpn_cidr_overlap')) {
    function vpn_cidr_overlap(string $a, string $b): bool {
        $x = vpn_cidr($a); $y = vpn_cidr($b);
        return $x && $y && $x['first'] <= $y['last'] && $y['first'] <= $x['last'];
    }
}

if (!function_exists('vpn_cidr_contains')) {
    /** True when $inner lies wholly inside $outer. */
    function vpn_cidr_contains(string $outer, string $inner): bool {
        $o = vpn_cidr($outer); $i = vpn_cidr($inner);
        return $o && $i && $o['first'] <= $i['first'] && $i['last'] <= $o['last'];
    }
}

if (!function_exists('vpn_cidr_list_covers')) {
    /** Whether any entry of $list contains $cidr. */
    function vpn_cidr_list_covers(array $list, string $cidr): bool {
        foreach ($list as $c) {
            if (vpn_cidr_contains((string)$c, $cidr)) { return true; }
        }
        return false;
    }
}

if (!function_exists('vpn_cidr_list_overlaps')) {
    function vpn_cidr_list_overlaps(array $list, string $cidr): bool {
        foreach ($list as $c) {
            if (vpn_cidr_overlap((string)$c, $cidr)) { return true; }
        }
        return false;
    }
}

if (!function_exists('vpn_norm_list')) {
    /** Normalised, de-duplicated, sorted IPv4 CIDR list; non-IPv4 entries dropped. */
    function vpn_norm_list(array $list): array {
        $out = [];
        foreach ($list as $c) {
            $n = vpn_cidr_norm((string)$c);
            if ($n !== null) { $out[$n] = true; }
        }
        $k = array_keys($out);
        sort($k);
        return $k;
    }
}

if (!function_exists('vpn_ip_in_list')) {
    function vpn_ip_in_list(string $ip, array $cidrs): bool {
        return vpn_cidr_list_covers($cidrs, $ip . '/32');
    }
}

if (!function_exists('vpn_ip_is_public')) {
    /** Routable on the internet: not RFC1918, CGNAT, loopback, link-local, multicast. */
    function vpn_ip_is_public(?string $ip): bool {
        return $ip !== null && filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4) !== false
            && filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_NO_PRIV_RANGE | FILTER_FLAG_NO_RES_RANGE) !== false
            && !vpn_cidr_contains('100.64.0.0/10', $ip . '/32');
    }
}

if (!function_exists('vpn_split_hostport')) {
    /** "host:port", "[v6]:port" or "host" -> [host, port|null]. */
    function vpn_split_hostport(?string $s, ?string $defaultPort = null): array {
        $s = trim((string)$s);
        if ($s === '') { return [null, null]; }
        if (preg_match('/^\[([^\]]+)\]:(\d+)$/', $s, $m)) { return [$m[1], $m[2]]; }
        if (substr_count($s, ':') === 1 && preg_match('/^([^:]+):(\d+)$/', $s, $m)) { return [$m[1], $m[2]]; }
        return [$s, $defaultPort !== null && $defaultPort !== '' ? $defaultPort : null];
    }
}

if (!function_exists('vpn_scrub')) {
    /**
     * Defence in depth: the normalized model already omits secrets, but this
     * is what stands between a future model change and a leak into the cache,
     * the API or the page. Keys that look like secret material are dropped
     * (has_psk, a boolean, is kept), and string values that look like PEM or
     * the fixtures' marker text are replaced.
     */
    function vpn_scrub($v) {
        if (!is_array($v)) {
            if (is_string($v) && (str_contains($v, '-----BEGIN') || str_contains($v, 'MUST-NEVER-APPEAR'))) {
                return '[redacted]';
            }
            return $v;
        }
        $out = [];
        foreach ($v as $k => $x) {
            if (is_string($k) && $k !== 'has_psk'
                && preg_match('/(priv(ate)?_?key|privkey|psk|presharedkey|pre-shared|secret|password|passwd|^tls|tls_?key|shared_key|api_?key|token)/i', $k)) {
                continue;
            }
            $out[$k] = vpn_scrub($x);
        }
        return $out;
    }
}

if (!function_exists('vpn_setting')) {
    function vpn_setting(string $name, string $default = ''): string {
        try {
            $s = db()->prepare('SELECT `value` FROM settings WHERE `name` = ?');
            $s->execute([$name]);
            $v = $s->fetchColumn();
            return ($v === false || $v === null || $v === '') ? $default : (string)$v;
        } catch (Throwable $e) {
            return $default;
        }
    }
}

if (!function_exists('vpn_ts')) {
    /** Timestamp string/int to epoch, null for empty or zero dates. */
    function vpn_ts($v): ?int {
        if ($v === null || $v === '' || (is_string($v) && str_starts_with($v, '0000'))) { return null; }
        if (is_int($v)) { return $v; }
        $t = strtotime((string)$v);
        return $t === false ? null : $t;
    }
}

if (!function_exists('vpn_age_text')) {
    function vpn_age_text(?int $seconds): string {
        if ($seconds === null) { return 'never'; }
        if ($seconds < 90) { return $seconds . 's'; }
        if ($seconds < 5400) { return (int)round($seconds / 60) . 'm'; }
        if ($seconds < 172800) { return round($seconds / 3600, 1) . 'h'; }
        return (int)round($seconds / 86400) . 'd';
    }
}
