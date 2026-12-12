<?php

declare(strict_types=1);

namespace Agit8or\Connect;

/**
 * Strict IP address and network handling with the same semantics as Python's `ipaddress` where the protocol
 * depends on them: strict parsing (no leading zeros, no zone ids), host bits zero in strict mode, containment,
 * overlap and subnet tests, and the RFC 5952 text form Python produces for IPv6 (longest run of two or more zero
 * groups compressed, the first on a tie, lower-case). IPv4-mapped addresses are never formatted here; callers
 * refuse or unwrap them first, because their text form differs between libraries.
 *
 * Addresses are [version (4|6), packed bytes]; networks are [version, packed network address, prefix length].
 */
final class Ip
{
    /** @return array{0:int,1:string}|null */
    public static function parse(mixed $value): ?array
    {
        if (!is_string($value) || $value === '' || strlen($value) > 64 || str_contains($value, '%')) {
            return null;
        }
        if (preg_match('/^[0-9.]+$/', $value)) {
            $b = @inet_pton($value);
            return ($b !== false && strlen($b) === 4) ? [4, $b] : null;
        }
        if (!preg_match('/^[0-9A-Fa-f:.]+$/', $value) || !str_contains($value, ':')) {
            return null;
        }
        $b = @inet_pton($value);
        return ($b !== false && strlen($b) === 16) ? [6, $b] : null;
    }

    public static function format(array $addr): string
    {
        [$v, $b] = $addr;
        if ($v === 4) {
            return implode('.', array_map('ord', str_split($b)));
        }
        $h = array_map(static fn($x) => ltrim(bin2hex($x), '0') ?: '0', str_split($b, 2));
        // Longest run (> 1) of '0' groups; first wins a tie (Python ipaddress._compress_hextets).
        $bestStart = -1;
        $bestLen = 0;
        $start = -1;
        $len = 0;
        foreach ($h as $i => $g) {
            if ($g === '0') {
                if ($start < 0) {
                    $start = $i;
                    $len = 0;
                }
                $len++;
                if ($len > $bestLen) {
                    $bestLen = $len;
                    $bestStart = $start;
                }
            } else {
                $start = -1;
            }
        }
        if ($bestLen > 1) {
            $left = implode(':', array_slice($h, 0, $bestStart));
            $right = implode(':', array_slice($h, $bestStart + $bestLen));
            return $left . '::' . $right;
        }
        return implode(':', $h);
    }

    /**
     * "addr" or "addr/prefix". Strict: host bits must be zero.
     *
     * @return array{0:int,1:string,2:int}|null
     */
    public static function parseNet(mixed $value, bool $strict = true): ?array
    {
        if (!is_string($value)) {
            return null;
        }
        $parts = explode('/', $value);
        if (count($parts) > 2) {
            return null;
        }
        $addr = self::parse($parts[0]);
        if ($addr === null) {
            return null;
        }
        $max = $addr[0] === 4 ? 32 : 128;
        $prefix = $max;
        if (count($parts) === 2) {
            if (!preg_match('/^[0-9]{1,3}$/', $parts[1]) || (int)$parts[1] > $max) {
                return null;
            }
            $prefix = (int)$parts[1];
        }
        $masked = self::mask($addr[1], $prefix);
        if ($strict && $masked !== $addr[1]) {
            return null;
        }
        return [$addr[0], $masked, $prefix];
    }

    public static function netText(array $net): string
    {
        return self::format([$net[0], $net[1]]) . '/' . $net[2];
    }

    public static function mask(string $bin, int $prefix): string
    {
        $out = '';
        $n = strlen($bin);
        for ($i = 0; $i < $n; $i++) {
            $bits = max(0, min(8, $prefix - $i * 8));
            $m = $bits === 0 ? 0 : (0xff << (8 - $bits)) & 0xff;
            $out .= chr(ord($bin[$i]) & $m);
        }
        return $out;
    }

    public static function contains(array $net, array $addr): bool
    {
        return $net[0] === $addr[0] && self::mask($addr[1], $net[2]) === $net[1];
    }

    public static function overlaps(array $a, array $b): bool
    {
        if ($a[0] !== $b[0]) {
            return false;
        }
        $p = min($a[2], $b[2]);
        return self::mask($a[1], $p) === self::mask($b[1], $p);
    }

    /** Is $a a subnet of (contained in) $b? */
    public static function subnetOf(array $a, array $b): bool
    {
        return $a[0] === $b[0] && $b[2] <= $a[2] && self::mask($a[1], $b[2]) === $b[1];
    }

    /** IPv4 address carried by an IPv4-mapped IPv6 address (::ffff:a.b.c.d), or null. */
    public static function mappedV4(array $addr): ?array
    {
        if ($addr[0] === 6 && substr($addr[1], 0, 12) === str_repeat("\0", 10) . "\xff\xff") {
            return [4, substr($addr[1], 12)];
        }
        return null;
    }

    public static function net(string $text): array
    {
        $n = self::parseNet($text);
        if ($n === null) {
            throw new \InvalidArgumentException("bad network literal {$text}");
        }
        return $n;
    }
}
