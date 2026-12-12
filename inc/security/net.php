<?php
/**
 * Security Center: IP / CIDR normalisation and special-use range screening for threat-intelligence data.
 *
 * security_net_normalize() turns one indicator into a canonical network ("198.51.100.0/24", "2001:db8::/32") or
 * refuses it with a reason. Public reputation data must never contain a default route, private or unique-local
 * space, loopback, link-local, multicast, CGNAT, documentation, benchmarking or other special-use ranges, nor a
 * prefix so broad that blocking it would cut off large parts of the internet: such lines are refused, not
 * silently "fixed". Allow lists (and manual entries) may contain private space; they pass $allowPrivate.
 *
 * Matching uses binary (inet_pton) prefixes so IPv4 and IPv6 never mix.
 *
 * @since 3.88.0
 */

/** IPv4 broader than /8 or IPv6 broader than /19 is refused in public block data. */
const SECURITY_NET_MIN_PREFIX = [4 => 8, 6 => 19];

if (!function_exists('security_net_special_ranges')) {
    /** [network, prefix, reason] - RFC 6890 special-purpose registries plus operational extras. */
    function security_net_special_ranges(): array
    {
        return [
            4 => [
                ['0.0.0.0', 8, 'this-network / default route'], ['10.0.0.0', 8, 'private (RFC 1918)'],
                ['100.64.0.0', 10, 'carrier-grade NAT'], ['127.0.0.0', 8, 'loopback'], ['169.254.0.0', 16, 'link-local'],
                ['172.16.0.0', 12, 'private (RFC 1918)'], ['192.0.0.0', 24, 'IETF protocol assignments'],
                ['192.0.2.0', 24, 'documentation'], ['192.88.99.0', 24, '6to4 relay anycast'],
                ['192.168.0.0', 16, 'private (RFC 1918)'], ['198.18.0.0', 15, 'benchmarking'],
                ['198.51.100.0', 24, 'documentation'], ['203.0.113.0', 24, 'documentation'], ['224.0.0.0', 4, 'multicast'],
                ['240.0.0.0', 4, 'reserved / broadcast'],
            ],
            6 => [
                ['::', 128, 'unspecified'], ['::1', 128, 'loopback'], ['::ffff:0:0', 96, 'IPv4-mapped'],
                ['64:ff9b::', 96, 'NAT64'], ['64:ff9b:1::', 48, 'local-use NAT64'], ['100::', 64, 'discard-only'],
                ['2001::', 23, 'IETF protocol assignments'], ['2001:db8::', 32, 'documentation'], ['2002::', 16, '6to4'],
                ['3fff::', 20, 'documentation'], ['fc00::', 7, 'unique-local'], ['fe80::', 10, 'link-local'],
                ['fec0::', 10, 'site-local (deprecated)'], ['ff00::', 8, 'multicast'],
            ],
        ];
    }
}

if (!function_exists('security_net_prefix_match')) {
    /** Whether the first $bits bits of two equal-length binary addresses agree. */
    function security_net_prefix_match(string $a, string $b, int $bits): bool
    {
        if (strlen($a) !== strlen($b)) {
            return false;
        }
        $bytes = intdiv($bits, 8);
        if ($bytes > 0 && substr($a, 0, $bytes) !== substr($b, 0, $bytes)) {
            return false;
        }
        $rem = $bits % 8;
        if ($rem === 0) {
            return true;
        }
        $mask = (0xFF << (8 - $rem)) & 0xFF;
        return (ord($a[$bytes]) & $mask) === (ord($b[$bytes]) & $mask);
    }

    /** Zero the host bits of a binary address. */
    function security_net_mask(string $bin, int $bits): string
    {
        $out = '';
        $len = strlen($bin);
        for ($i = 0; $i < $len; $i++) {
            $keep = max(0, min(8, $bits - $i * 8));
            $out .= chr(ord($bin[$i]) & ((0xFF << (8 - $keep)) & 0xFF));
        }
        return $out;
    }
}

if (!function_exists('security_net_normalize')) {
    /**
     * Normalise an IPv4/IPv6 address or CIDR.
     *
     * @return array{ok:bool, value:string, family:int, bin:string, prefix:int, reason:string}
     *   value is canonical ("a.b.c.d/nn" or compressed IPv6 "/nn"); host bits must be zero or the line is refused
     *   (a feed that writes 1.2.3.4/24 is ambiguous). A bare address becomes /32 or /128.
     */
    function security_net_normalize(string $raw, bool $allowPrivate = false): array
    {
        $fail = fn(string $why) => ['ok' => false, 'value' => '', 'family' => 0, 'bin' => '', 'prefix' => 0, 'reason' => $why];
        $s = trim($raw);
        if ($s === '' || strlen($s) > 64 || preg_match('/[^0-9A-Fa-f:.\/]/', $s)) {
            return $fail('not an IP address or CIDR');
        }
        $parts = explode('/', $s);
        if (count($parts) > 2) {
            return $fail('not an IP address or CIDR');
        }
        $addr = $parts[0];
        if (!filter_var($addr, FILTER_VALIDATE_IP)) {
            return $fail('not an IP address or CIDR');
        }
        $bin = inet_pton($addr);
        $family = strlen($bin) === 4 ? 4 : 6;
        $max = $family === 4 ? 32 : 128;
        if (count($parts) === 2) {
            if (!preg_match('/^\d{1,3}$/', $parts[1]) || (int)$parts[1] > $max) {
                return $fail('invalid prefix length');
            }
            $prefix = (int)$parts[1];
        } else {
            $prefix = $max;
        }
        if (security_net_mask($bin, $prefix) !== $bin) {
            return $fail('host bits set in a network prefix');
        }
        if ($family === 6 && substr($bin, 0, 12) === "\0\0\0\0\0\0\0\0\0\0\xff\xff" && !$allowPrivate) {
            return $fail('IPv4-mapped IPv6 address (use the IPv4 form)');
        }
        if (!$allowPrivate) {
            if ($prefix < SECURITY_NET_MIN_PREFIX[$family]) {
                return $fail($prefix === 0 ? 'default route' : "prefix /{$prefix} is broader than /" . SECURITY_NET_MIN_PREFIX[$family]);
            }
            foreach (security_net_special_ranges()[$family] as [$net, $bits, $why]) {
                $nb = inet_pton($net);
                // Refuse when the entry lies inside the special range or contains it.
                $common = min($bits, $prefix);
                if (security_net_prefix_match($bin, $nb, $common)) {
                    return $fail("special-use range: {$why}");
                }
            }
        } elseif ($prefix === 0) {
            return $fail('default route');
        }
        $value = inet_ntop($bin) . '/' . $prefix;
        return ['ok' => true, 'value' => $value, 'family' => $family, 'bin' => $bin, 'prefix' => $prefix, 'reason' => ''];
    }
}

if (!function_exists('security_net_contains')) {
    /** Whether canonical network $net contains the address or network $what (both canonical CIDR strings). */
    function security_net_contains(string $net, string $what): bool
    {
        [$na, $np] = explode('/', $net) + [1 => null];
        [$wa, $wp] = explode('/', $what) + [1 => null];
        $nb = @inet_pton($na);
        $wb = @inet_pton($wa);
        if ($nb === false || $wb === false || strlen($nb) !== strlen($wb)) {
            return false;
        }
        $max = strlen($nb) * 8;
        $np = $np === null ? $max : (int)$np;
        $wp = $wp === null ? $max : (int)$wp;
        return $wp >= $np && security_net_prefix_match($nb, $wb, $np);
    }
}

if (!function_exists('security_net_parse_lookup')) {
    /** A technician's lookup input (address or CIDR, private allowed) as canonical CIDR, or null. */
    function security_net_parse_lookup(string $input): ?string
    {
        $n = security_net_normalize($input, true);
        if ($n['ok']) {
            return $n['value'];
        }
        // An address with host bits and a prefix ("1.2.3.4/24") is looked up as the address.
        $addr = explode('/', trim($input))[0];
        $n = security_net_normalize($addr, true);
        return $n['ok'] ? $n['value'] : null;
    }
}
