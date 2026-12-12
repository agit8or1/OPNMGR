<?php

declare(strict_types=1);

namespace Agit8or\Connect;

/** base64url, digests and constant-time comparison. */
final class Bytes
{
    public static function b64url(string $data): string
    {
        return rtrim(strtr(base64_encode($data), '+/', '-_'), '=');
    }

    public static function fromB64url(string $s): string
    {
        if (!preg_match('/^[A-Za-z0-9_-]*$/', $s) || strlen($s) % 4 === 1) {
            throw new ConnectError(ConnectError::INVALID_REQUEST, 'not base64url');
        }
        $raw = base64_decode(strtr($s, '-_', '+/') . str_repeat('=', (4 - strlen($s) % 4) % 4), true);
        if ($raw === false) {
            throw new ConnectError(ConnectError::INVALID_REQUEST, 'not base64url');
        }
        return $raw;
    }

    public static function sha256Hex(string $data): string
    {
        return hash('sha256', $data);
    }

    public static function sha256B64url(string $data): string
    {
        return self::b64url(hash('sha256', $data, true));
    }

    public static function equals(string $a, string $b): bool
    {
        return hash_equals($a, $b);
    }

    /** URL-safe random token, as Python's secrets.token_urlsafe(n). */
    public static function randomToken(int $bytes = 24): string
    {
        return self::b64url(random_bytes($bytes));
    }

    public static function uuid4(): string
    {
        $b = random_bytes(16);
        $b[6] = chr((ord($b[6]) & 0x0f) | 0x40);
        $b[8] = chr((ord($b[8]) & 0x3f) | 0x80);
        $h = bin2hex($b);
        return substr($h, 0, 8) . '-' . substr($h, 8, 4) . '-' . substr($h, 12, 4) . '-' . substr($h, 16, 4) . '-' . substr($h, 20);
    }
}
