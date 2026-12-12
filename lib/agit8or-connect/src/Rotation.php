<?php

declare(strict_types=1);

namespace Agit8or\Connect;

/**
 * Key rotation state machine (PROTOCOL.md §11): staged -> active -> retiring -> retired, staged -> failed.
 * One active key per connection per side; only active signs; peers accept active and retiring.
 */
final class Rotation
{
    public const STAGED = 'staged';
    public const ACTIVE = 'active';
    public const RETIRING = 'retiring';
    public const RETIRED = 'retired';
    public const FAILED = 'failed';
    public const VERIFYING = [self::ACTIVE, self::RETIRING];
    public const PUBLISHED = [self::STAGED, self::ACTIVE, self::RETIRING];
    private const T = ['staged:validated' => 'active', 'staged:validation_failed' => 'failed', 'staged:revoke' => 'retired',
                       'active:superseded' => 'retiring', 'active:revoke' => 'retired', 'retiring:overlap_over' => 'retired',
                       'retiring:revoke' => 'retired'];

    public static function transition(string $state, string $event): string
    {
        $next = self::T["{$state}:{$event}"] ?? null;
        if ($next === null) {
            throw new \DomainException("cannot {$event} a {$state} key");
        }
        return $next;
    }

    /** @param array<int, array{kid:string, state:string, activated_at?:?int, retire_after?:?int}> $keys */
    public static function dueForRotation(array $keys, int $now, int $intervalS): bool
    {
        $active = null;
        foreach ($keys as $k) {
            if ($k['state'] === self::STAGED) {
                return false;
            }
            if ($k['state'] === self::ACTIVE && $active === null) {
                $active = $k;
            }
        }
        return $active !== null && (int)($active['activated_at'] ?? 0) + $intervalS <= $now;
    }

    /** @return string[] kids whose overlap is over */
    public static function toRetire(array $keys, int $now): array
    {
        $out = [];
        foreach ($keys as $k) {
            if ($k['state'] === self::RETIRING && isset($k['retire_after']) && $k['retire_after'] <= $now) {
                $out[] = $k['kid'];
            }
        }
        return $out;
    }
}
