<?php
/**
 * Set arithmetic for static rule analysis (inc/rule_analysis.php, roadmap rules.analysis).
 *
 * Address sets are kept per address family as sorted, merged lists of closed ranges [lo, hi] of packed binary addresses
 * (4 bytes for IPv4, 16 for IPv6), which compare correctly with strcmp(). Port sets are lists of integer ranges. A value
 * the configuration does not pin down (an URL table, a GeoIP alias, an interface address assigned by DHCP, a host name,
 * the firewall's own addresses) is never guessed: it becomes a named symbol, and a symbol only ever proves anything
 * when the SAME symbol appears on both sides (it denotes the same set at the same moment). Every comparison answers
 * 'yes', 'no' or 'unknown'.
 */

if (!function_exists('ra_bin_inc')) {
    /** The next address, or null past the end of the family. */
    function ra_bin_inc(string $b): ?string
    {
        for ($i = strlen($b) - 1; $i >= 0; $i--) {
            $o = ord($b[$i]);
            if ($o < 255) {
                $b[$i] = chr($o + 1);
                return $b;
            }
            $b[$i] = "\0";
        }
        return null;
    }

    /** The previous address, or null before the start. */
    function ra_bin_dec(string $b): ?string
    {
        for ($i = strlen($b) - 1; $i >= 0; $i--) {
            $o = ord($b[$i]);
            if ($o > 0) {
                $b[$i] = chr($o - 1);
                return $b;
            }
            $b[$i] = "\xff";
        }
        return null;
    }

    /** Full range of a family: 4 or 6. */
    function ra_family_full(int $fam): array
    {
        $n = $fam === 4 ? 4 : 16;
        return [[str_repeat("\0", $n), str_repeat("\xff", $n)]];
    }

    /**
     * A literal address, CIDR network or "a-b" range as [family, lo, hi], or null when it is none of those.
     * A host part set in a CIDR (192.0.2.10/24) is the network pf loads (192.0.2.0/24).
     */
    function ra_parse_ip_token(string $t): ?array
    {
        $t = trim($t);
        if ($t === '') {
            return null;
        }
        if (preg_match('/^([0-9A-Fa-f:.]+)\s*-\s*([0-9A-Fa-f:.]+)$/', $t, $m) && str_contains($t, '-')) {
            $a = @inet_pton($m[1]);
            $b = @inet_pton($m[2]);
            if ($a === false || $b === false || strlen($a) !== strlen($b) || strcmp($a, $b) > 0) {
                return null;
            }
            return [strlen($a) === 4 ? 4 : 6, $a, $b];
        }
        $bits = null;
        if (str_contains($t, '/')) {
            [$t, $b] = explode('/', $t, 2);
            if (!ctype_digit($b)) {
                return null;
            }
            $bits = (int)$b;
        }
        $p = @inet_pton($t);
        if ($p === false) {
            return null;
        }
        $len = strlen($p);
        $max = $len * 8;
        $bits = $bits ?? $max;
        if ($bits > $max) {
            return null;
        }
        $lo = $p;
        $hi = $p;
        for ($i = 0; $i < $len; $i++) {
            $keep = max(0, min(8, $bits - $i * 8));
            $mask = $keep === 0 ? 0 : (0xff << (8 - $keep)) & 0xff;
            $lo[$i] = chr(ord($p[$i]) & $mask);
            $hi[$i] = chr((ord($p[$i]) & $mask) | (~$mask & 0xff));
        }
        return [$len === 4 ? 4 : 6, $lo, $hi];
    }

    /** Text of a packed range, as a network when it is one. */
    function ra_range_text(array $r): string
    {
        [$lo, $hi] = $r;
        $a = inet_ntop($lo);
        if ($lo === $hi) {
            return (string)$a;
        }
        $len = strlen($lo) * 8;
        for ($bits = 0; $bits <= $len; $bits++) {
            $p = ra_parse_ip_token($a . '/' . $bits);
            if ($p !== null && $p[1] === $lo && $p[2] === $hi) {
                return $a . '/' . $bits;
            }
        }
        return $a . '-' . inet_ntop($hi);
    }

    /** Sort and merge ranges (adjacent ones too). Works for packed strings and for integers. */
    function ra_ranges_norm(array $rs): array
    {
        if (!$rs) {
            return [];
        }
        $isInt = is_int($rs[0][0]);
        usort($rs, fn($a, $b) => $isInt ? $a[0] <=> $b[0] : strcmp($a[0], $b[0]));
        $out = [];
        foreach ($rs as $r) {
            $n = count($out);
            if ($n) {
                $last = $out[$n - 1];
                $next = $isInt ? $last[1] + 1 : ra_bin_inc($last[1]);
                $touch = $isInt ? $r[0] <= $next : ($next === null || strcmp($r[0], $next) <= 0);
                if ($touch) {
                    $bigger = $isInt ? max($last[1], $r[1]) : (strcmp($r[1], $last[1]) > 0 ? $r[1] : $last[1]);
                    $out[$n - 1] = [$last[0], $bigger];
                    continue;
                }
            }
            $out[] = $r;
        }
        return $out;
    }

    /** Whether every range of $b lies within the union of $a (both normalised). */
    function ra_ranges_subset(array $b, array $a): bool
    {
        foreach ($b as $r) {
            $inside = false;
            foreach ($a as $s) {
                $c1 = is_int($r[0]) ? $r[0] >= $s[0] : strcmp($r[0], $s[0]) >= 0;
                $c2 = is_int($r[1]) ? $r[1] <= $s[1] : strcmp($r[1], $s[1]) <= 0;
                if ($c1 && $c2) {
                    $inside = true;
                    break;
                }
            }
            if (!$inside) {
                return false;
            }
        }
        return true;
    }

    /** Intersection of two normalised range lists. */
    function ra_ranges_intersect(array $a, array $b): array
    {
        $out = [];
        foreach ($a as $r) {
            foreach ($b as $s) {
                $isInt = is_int($r[0]);
                $lo = $isInt ? max($r[0], $s[0]) : (strcmp($r[0], $s[0]) >= 0 ? $r[0] : $s[0]);
                $hi = $isInt ? min($r[1], $s[1]) : (strcmp($r[1], $s[1]) <= 0 ? $r[1] : $s[1]);
                if ($isInt ? $lo <= $hi : strcmp($lo, $hi) <= 0) {
                    $out[] = [$lo, $hi];
                }
            }
        }
        return ra_ranges_norm($out);
    }

    /** Complement of a normalised packed range list within its family. */
    function ra_ranges_complement(array $a, int $fam): array
    {
        [[$min, $max]] = ra_family_full($fam);
        $out = [];
        $cur = $min;
        foreach ($a as [$lo, $hi]) {
            if ($cur !== null && strcmp($lo, $cur) > 0) {
                $out[] = [$cur, ra_bin_dec($lo)];
            }
            $cur = ra_bin_inc($hi);
            if ($cur === null) {
                break;
            }
        }
        if ($cur !== null && strcmp($cur, $max) <= 0) {
            $out[] = [$cur, $max];
        }
        return $out;
    }

    /** Complement of a normalised port range list within 0-65535. */
    function ra_ports_complement(array $a): array
    {
        $out = [];
        $cur = 0;
        foreach ($a as [$lo, $hi]) {
            if ($lo > $cur) {
                $out[] = [$cur, $lo - 1];
            }
            $cur = $hi + 1;
        }
        if ($cur <= 65535) {
            $out[] = [$cur, 65535];
        }
        return $out;
    }

    /**
     * An address set: ['r4' => ranges, 'r6' => ranges, 'sym' => [name => true], 'neg_sym' => bool, 'text' => string].
     * neg_sym marks a negated set that holds a symbol: its complement cannot be computed, so it proves nothing.
     */
    function ra_addr_empty(): array
    {
        return ['r4' => [], 'r6' => [], 'sym' => [], 'neg_sym' => false, 'any' => false];
    }

    function ra_addr_any(): array
    {
        return ['r4' => ra_family_full(4), 'r6' => ra_family_full(6), 'sym' => [], 'neg_sym' => false, 'any' => true];
    }

    /** Apply a negation (pf "!"): exact sets are complemented; a set with a symbol is marked unprovable. */
    function ra_addr_negate(array $s): array
    {
        if ($s['sym']) {
            $s['neg_sym'] = true;
            return $s;
        }
        $n = ['r4' => ra_ranges_complement($s['r4'], 4), 'r6' => ra_ranges_complement($s['r6'], 6), 'sym' => [], 'neg_sym' => false, 'any' => false];
        $n['any'] = $n['r4'] === ra_family_full(4) && $n['r6'] === ra_family_full(6);
        return $n;
    }

    /** Whether the set (for a family) matches nothing for certain. */
    function ra_addr_family_empty(array $s, int $fam): bool
    {
        return !$s['sym'] && !$s['neg_sym'] && !$s['r' . $fam];
    }

    /** Whether $b is within $a, for one family: yes, no or unknown. */
    function ra_addr_subset(array $b, array $a, int $fam): string
    {
        $k = 'r' . $fam;
        if (ra_addr_family_empty($b, $fam)) {
            return 'yes';
        }
        if (!$a['sym'] && !$a['neg_sym'] && $a[$k] === ra_family_full($fam)) {
            return 'yes';
        }
        if ($a['neg_sym'] || $b['neg_sym']) {
            return 'unknown';
        }
        $symsCovered = !array_diff_key($b['sym'], $a['sym']);
        if (ra_ranges_subset($b[$k], $a[$k]) && $symsCovered) {
            return 'yes';
        }
        if (!$a['sym'] && !$b['sym']) {
            return 'no';
        }
        return 'unknown';
    }

    /** Whether $a and $b share an address, for one family: yes, no or unknown. */
    function ra_addr_overlap(array $a, array $b, int $fam): string
    {
        $k = 'r' . $fam;
        if (ra_addr_family_empty($a, $fam) || ra_addr_family_empty($b, $fam)) {
            return 'no';
        }
        if (!$a['neg_sym'] && !$b['neg_sym'] && ra_ranges_intersect($a[$k], $b[$k])) {
            return 'yes';
        }
        if (!$a['neg_sym'] && !$b['neg_sym'] && array_intersect_key($a['sym'], $b['sym'])) {
            return 'yes';
        }
        return ($a['sym'] || $b['sym'] || $a['neg_sym'] || $b['neg_sym']) ? 'unknown' : 'no';
    }

    /** Union of two sets (no negation involved). */
    function ra_addr_union(array $a, array $b): array
    {
        $u = ['r4' => ra_ranges_norm(array_merge($a['r4'], $b['r4'])), 'r6' => ra_ranges_norm(array_merge($a['r6'], $b['r6'])),
              'sym' => $a['sym'] + $b['sym'], 'neg_sym' => $a['neg_sym'] || $b['neg_sym'], 'any' => false];
        $u['any'] = !$u['sym'] && !$u['neg_sym'] && $u['r4'] === ra_family_full(4) && $u['r6'] === ra_family_full(6);
        return $u;
    }

    /** A port set: null means any port; otherwise ['r' => int ranges, 'sym' => [name => true], 'neg' => false]. */
    function ra_ports_subset(?array $b, ?array $a): string
    {
        if ($a === null) {
            return 'yes';
        }
        $aFull = !$a['sym'] && $a['r'] === [[0, 65535]];
        if ($aFull) {
            return 'yes';
        }
        if ($b === null) {
            return $a['sym'] ? 'unknown' : 'no';
        }
        if (ra_ranges_subset($b['r'], $a['r']) && !array_diff_key($b['sym'], $a['sym'])) {
            return 'yes';
        }
        return ($a['sym'] || $b['sym']) ? 'unknown' : 'no';
    }

    function ra_ports_overlap(?array $a, ?array $b): string
    {
        if ($a === null || $b === null) {
            return 'yes';
        }
        if (ra_ranges_intersect($a['r'], $b['r']) || array_intersect_key($a['sym'], $b['sym'])) {
            return 'yes';
        }
        return ($a['sym'] || $b['sym']) ? 'unknown' : 'no';
    }

    function ra_ports_union(?array $a, ?array $b): ?array
    {
        if ($a === null || $b === null) {
            return null;
        }
        return ['r' => ra_ranges_norm(array_merge($a['r'], $b['r'])), 'sym' => $a['sym'] + $b['sym']];
    }

    /** Tri-state AND: any 'no' wins, then any 'unknown'. */
    function ra_all(array $results): string
    {
        if (in_array('no', $results, true)) {
            return 'no';
        }
        return in_array('unknown', $results, true) ? 'unknown' : 'yes';
    }
}
