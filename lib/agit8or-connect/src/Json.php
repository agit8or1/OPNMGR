<?php

declare(strict_types=1);

namespace Agit8or\Connect;

/**
 * JSON values in PHP and canonical JSON (PROTOCOL.md §3.1).
 *
 * PHP arrays cannot tell an empty object from an empty list, or `{"0": 1}` from `[1]`. Json::decode() therefore
 * returns associative arrays for objects EXCEPT when that would be ambiguous (empty, or keys that look like list
 * indexes), in which case the object stays a \stdClass. Json::canonical() encodes \stdClass and associative
 * arrays as objects and list arrays as arrays; build objects that may be empty as `new \stdClass()` (or
 * Json::obj()).
 *
 * Canonical JSON is what JavaScript produces from a key-sorting JSON.stringify: keys sorted by UTF-16 code
 * units, no insignificant whitespace, ECMAScript string escaping (only ", \\, and control characters; U+2028 and
 * non-ASCII stay literal) and ECMAScript number formatting; non-finite numbers and integers beyond 2^53-1 are
 * refused. Byte-exact with the Python and TypeScript SDKs (test-vectors/canonical-json.json).
 */
final class Json
{
    public const MAX_SAFE_INTEGER = 9007199254740991;
    public const MAX_DEPTH = 64;

    /** Decode strictly. Throws invalid_request for anything that is not valid UTF-8 JSON. */
    public static function decode(string $json): mixed
    {
        try {
            $v = json_decode($json, false, self::MAX_DEPTH, JSON_THROW_ON_ERROR | JSON_BIGINT_AS_STRING);
        } catch (\JsonException $e) {
            throw new ConnectError(ConnectError::INVALID_REQUEST, 'malformed JSON');
        }
        return self::fromStd($v);
    }

    private static function fromStd(mixed $v): mixed
    {
        if ($v instanceof \stdClass) {
            $props = get_object_vars($v);
            if ($props === []) {
                return new \stdClass();
            }
            $out = [];
            foreach ($props as $k => $item) {
                $out[(string)$k] = self::fromStd($item);
            }
            // Integer-like keys would turn the PHP array into a list: keep those objects as stdClass.
            foreach (array_keys($out) as $k) {
                if (is_int($k)) {
                    $o = new \stdClass();
                    foreach ($out as $kk => $vv) {
                        $o->{(string)$kk} = $vv;
                    }
                    return $o;
                }
            }
            return $out;
        }
        if (is_array($v)) {
            return array_map([self::class, 'fromStd'], $v);
        }
        return $v;
    }

    /** An object value, for when it may be empty. */
    public static function obj(array $members = []): \stdClass|array
    {
        return $members === [] ? new \stdClass() : $members;
    }

    public static function isObject(mixed $v): bool
    {
        return $v instanceof \stdClass || (is_array($v) && ($v === [] ? false : !array_is_list($v)));
    }

    /** Members of an object value as an array (string keys), or null when $v is not an object. */
    public static function members(mixed $v): ?array
    {
        if ($v instanceof \stdClass) {
            return get_object_vars($v);
        }
        if (is_array($v) && $v !== [] && !array_is_list($v)) {
            return $v;
        }
        return null;
    }

    public static function canonical(mixed $value): string
    {
        return self::enc($value, 0);
    }

    private static function enc(mixed $v, int $depth): string
    {
        if ($depth > self::MAX_DEPTH) {
            throw new ConnectError(ConnectError::INVALID_REQUEST, 'canonical_json: nesting too deep');
        }
        if ($v === null) {
            return 'null';
        }
        if ($v === true) {
            return 'true';
        }
        if ($v === false) {
            return 'false';
        }
        if (is_string($v)) {
            return self::str($v);
        }
        if (is_int($v)) {
            if ($v > self::MAX_SAFE_INTEGER || $v < -self::MAX_SAFE_INTEGER) {
                throw new ConnectError(ConnectError::INVALID_REQUEST, 'canonical_json: number out of range');
            }
            return (string)$v;
        }
        if (is_float($v)) {
            return self::num($v);
        }
        if ($v instanceof \stdClass || (is_array($v) && $v !== [] && !array_is_list($v))) {
            $members = $v instanceof \stdClass ? get_object_vars($v) : $v;
            $keys = array_map('strval', array_keys($members));
            $sortKeys = [];
            foreach ($keys as $k) {
                if (!mb_check_encoding($k, 'UTF-8')) {
                    throw new ConnectError(ConnectError::INVALID_REQUEST, 'canonical_json: invalid UTF-8');
                }
                $sortKeys[$k] = mb_convert_encoding($k, 'UTF-16BE', 'UTF-8');
            }
            usort($keys, static fn($a, $b) => strcmp($sortKeys[$a], $sortKeys[$b]));
            $parts = [];
            foreach ($keys as $k) {
                $item = $v instanceof \stdClass ? $v->{$k} : ($members[$k] ?? $members[(int)$k] ?? null);
                if (!$v instanceof \stdClass && !array_key_exists($k, $members)) {
                    $item = $members[(int)$k];
                }
                $parts[] = self::str($k) . ':' . self::enc($item, $depth + 1);
            }
            return '{' . implode(',', $parts) . '}';
        }
        if (is_array($v)) {
            return '[' . implode(',', array_map(fn($x) => self::enc($x, $depth + 1), $v)) . ']';
        }
        throw new ConnectError(ConnectError::INVALID_REQUEST, 'canonical_json: unsupported type ' . get_debug_type($v));
    }

    private static function str(string $s): string
    {
        if (!mb_check_encoding($s, 'UTF-8')) {
            throw new ConnectError(ConnectError::INVALID_REQUEST, 'canonical_json: invalid UTF-8');
        }
        $out = '"';
        $len = strlen($s);
        for ($i = 0; $i < $len; $i++) {
            $c = $s[$i];
            $o = ord($c);
            if ($c === '"') {
                $out .= '\\"';
            } elseif ($c === '\\') {
                $out .= '\\\\';
            } elseif ($o < 0x20) {
                $out .= match ($o) {
                    0x08 => '\\b', 0x0c => '\\f', 0x0a => '\\n', 0x0d => '\\r', 0x09 => '\\t',
                    default => sprintf('\\u%04x', $o),
                };
            } else {
                $out .= $c; // UTF-8 bytes pass through: valid UTF-8 cannot hold lone surrogates.
            }
        }
        return $out . '"';
    }

    /** ECMAScript Number.prototype.toString for a finite double. */
    private static function num(float $n): string
    {
        if (!is_finite($n)) {
            throw new ConnectError(ConnectError::INVALID_REQUEST, 'canonical_json: number out of range');
        }
        if ($n == 0.0) {
            return '0';
        }
        if (floor($n) === $n && abs($n) <= self::MAX_SAFE_INTEGER) {
            return (string)(int)$n;
        }
        if (floor($n) === $n) {
            throw new ConnectError(ConnectError::INVALID_REQUEST, 'canonical_json: number out of range');
        }
        $sign = $n < 0 ? '-' : '';
        // Shortest round-trip digits, as JavaScript uses (serialize_precision = -1).
        $old = ini_get('serialize_precision');
        ini_set('serialize_precision', '-1');
        $repr = var_export(abs($n), true);
        ini_set('serialize_precision', (string)$old);
        if (!preg_match('/^(\d+)(?:\.(\d+))?(?:E([+-]?\d+))?$/i', $repr, $m)) {
            throw new ConnectError(ConnectError::INVALID_REQUEST, 'canonical_json: unexpected number form');
        }
        $int = $m[1];
        $frac = $m[2] ?? '';
        $exp = isset($m[3]) ? (int)$m[3] : 0;
        $digits = ltrim($int . $frac, '0');
        $lead = strlen($int . $frac) - strlen(ltrim($int . $frac, '0'));
        $point = strlen($int) + $exp - $lead;          // decimal point position relative to $digits
        $digits = rtrim($digits, '0');
        if ($digits === '') {
            return '0';
        }
        $k = strlen($digits);
        if ($k <= $point && $point <= 21) {
            return $sign . $digits . str_repeat('0', $point - $k);
        }
        if (0 < $point && $point <= 21) {
            return $sign . substr($digits, 0, $point) . '.' . substr($digits, $point);
        }
        if (-6 < $point && $point <= 0) {
            return $sign . '0.' . str_repeat('0', -$point) . $digits;
        }
        $e = $point - 1;
        $mant = $digits[0] . ($k > 1 ? '.' . substr($digits, 1) : '');
        return $sign . $mant . 'e' . ($e >= 0 ? '+' : '-') . abs($e);
    }
}
