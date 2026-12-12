<?php

declare(strict_types=1);

namespace Agit8or\Connect;

/** Scope names and tiers (PROTOCOL.md §7). A scope is never a wildcard. */
final class Scopes
{
    public const READ = 'read';
    public const WRITE = 'write';
    public const HIGH_RISK = 'high_risk';
    public const ADMIN = 'admin';
    public const RISKS = [self::READ, self::WRITE, self::HIGH_RISK, self::ADMIN];
    public const ELEVATED = [self::HIGH_RISK, self::ADMIN];
    public const MAX_SCOPES = 64;
    private const RE = '/^[a-z][a-z0-9_]{0,40}(\.[a-z][a-z0-9_]{0,40}){0,3}:[a-z][a-z0-9_]{0,40}$/';

    public static function valid(mixed $name): bool
    {
        return is_string($name) && preg_match(self::RE, $name) === 1;
    }

    /** @return string[] sorted, unique */
    public static function parse(mixed $s): array
    {
        if (!is_string($s)) {
            throw new ConnectError(ConnectError::INVALID_SCOPE, 'scope must be a string');
        }
        $out = array_values(array_unique(array_filter(explode(' ', $s), static fn($p) => $p !== '')));
        sort($out, SORT_STRING);
        if (count($out) > self::MAX_SCOPES) {
            throw new ConnectError(ConnectError::INVALID_SCOPE, 'malformed scope');
        }
        foreach ($out as $p) {
            if (!self::valid($p)) {
                throw new ConnectError(ConnectError::INVALID_SCOPE, 'malformed scope');
            }
        }
        return $out;
    }
}
