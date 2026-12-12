<?php

declare(strict_types=1);

namespace Agit8or\Connect;

/**
 * Negotiated extensions after revision 1.1 (PROTOCOL.md §18): dpop-nonce/1 (server-provided DPoP nonces) and
 * actor/1 (delegated-user attribution). Used on a connection only when both installations advertised them.
 * test-vectors/extensions.json.
 */
final class Extensions
{
    public const DPOP_NONCE = 'dpop-nonce';
    public const ACTOR = 'actor';
    public const ACTION_APPROVAL = 'action-approval';
    public const HARDENING = ['dpop-nonce' => [1], 'actor' => [1], 'action-approval' => [1]];
    public const USE_DPOP_NONCE = 'use_dpop_nonce';
    public const NONCE_HEADER = 'DPoP-Nonce';
    public const INVALID_ACTOR = 'invalid_actor';
    private const NONCE_RE = '/^[A-Za-z0-9_-]{32,64}$/D';
    private const ACTOR_RE = '/^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/D';

    public static function discoveryExtensions(array $ours = self::HARDENING): array
    {
        return array_map('max', $ours);
    }

    public static function validateActor(mixed $sub): string
    {
        if (!is_string($sub) || !preg_match(self::ACTOR_RE, $sub)) {
            throw new ConnectError(self::INVALID_ACTOR, 'actor must be an opaque id of 1-128 characters [A-Za-z0-9._:-]', 400);
        }
        return $sub;
    }

    public static function actorClaim(string $sub): array
    {
        return ['act' => ['sub' => self::validateActor($sub)]];
    }

    /** The actor of a verified access token, or null; refused when actor/1 was not negotiated or malformed. */
    public static function actorOf(array $claims, array $negotiated): ?string
    {
        if (!array_key_exists('act', $claims) || $claims['act'] === null) {
            return null;
        }
        if (($negotiated[self::ACTOR] ?? null) !== 1) {
            throw new ConnectError(ConnectError::INVALID_TOKEN, 'actor tokens were not negotiated for this connection', 401);
        }
        $act = Json::members($claims['act']);
        if ($act === null || array_diff(array_keys($act), ['sub']) || !is_string($act['sub'] ?? null)) {
            throw new ConnectError(ConnectError::INVALID_TOKEN, 'actor claim malformed (nested delegation is not supported)', 401);
        }
        try {
            return self::validateActor($act['sub']);
        } catch (ConnectError) {
            throw new ConnectError(ConnectError::INVALID_TOKEN, 'actor claim malformed', 401);
        }
    }

    public static function operatorFor(string $connectionId, ?string $actor): string
    {
        return $actor ? "actor:{$connectionId}:{$actor}" : "connection:{$connectionId}";
    }

    public static function newNonceSecret(): string
    {
        return random_bytes(32);
    }

    public static function nonceIssuer(string $secret, int $window = 300, ?callable $clock = null): NonceIssuer
    {
        return new NonceIssuer($secret, $window, $clock);
    }
}
