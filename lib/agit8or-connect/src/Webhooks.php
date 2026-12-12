<?php

declare(strict_types=1);

namespace Agit8or\Connect;

/**
 * Signed events (PROTOCOL.md §9).
 *
 * signing string = "agit8or-connect-event-v1\n" + connection + "\n" + event id + "\n" + timestamp + "\n"
 *                  + sender installation + "\n" + receiver installation + "\n" + sha256_hex(body)
 */
final class Webhooks
{
    public const PREFIX = 'agit8or-connect-event-v1';
    public const SKEW = 120;
    public const MAX_HOPS = 4;
    public const MAX_BODY = 1048576;
    public const MAX_ATTEMPTS = 12;
    public const H_CONNECTION = 'Agit8or-Connection';
    public const H_EVENT_ID = 'Agit8or-Event-Id';
    public const H_TIMESTAMP = 'Agit8or-Timestamp';
    public const H_KEY_ID = 'Agit8or-Key-Id';
    public const H_SIGNATURE = 'Agit8or-Signature';
    public const EVENT_TYPE_RE = '/^[a-z][a-z0-9_]*(\.[a-z][a-z0-9_]*){1,4}$/';
    public const UUID_RE = '/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/';
    /** Connection-level events: no tenant, accepted from any active connection without events:publish. */
    public const CONNECTION_EVENTS = ['connect.test', 'connect.connection.revoked'];

    public static function signingString(string $connectionId, string $eventId, int $timestamp, string $sender,
                                         string $receiver, string $body): string
    {
        return implode("\n", [self::PREFIX, $connectionId, $eventId, (string)$timestamp, $sender, $receiver, Bytes::sha256Hex($body)]);
    }

    /** @return array<string,string> request headers */
    public static function sign(PrivateKey $key, string $connectionId, string $eventId, string $sender, string $receiver,
                                string $body, ?int $timestamp = null): array
    {
        $ts = $timestamp ?? time();
        $msg = self::signingString($connectionId, $eventId, $ts, $sender, $receiver, $body);
        return [self::H_CONNECTION => $connectionId, self::H_EVENT_ID => $eventId, self::H_TIMESTAMP => (string)$ts,
                self::H_KEY_ID => Keys::thumbprint($key), self::H_SIGNATURE => Bytes::b64url($key->sign($msg)),
                'Content-Type' => 'application/json'];
    }

    private static function header(array $headers, string $name): string
    {
        foreach ($headers as $k => $v) {
            if (strcasecmp((string)$k, $name) === 0) {
                return is_string($v) ? $v : '';
            }
        }
        return '';
    }

    /**
     * Authentic and fresh, or throws. The caller then records the event id (dedup) in the replay store.
     *
     * @param array<string,PublicKey> $keys the connection's keys
     * @return array{0: string, 1: string} [event id, kid]
     */
    public static function verify(array $headers, string $body, array $keys, string $sender, string $receiver,
                                  string $connectionId, ?int $now = null): array
    {
        if (strlen($body) > self::MAX_BODY) {
            throw new ConnectError(ConnectError::TOO_LARGE, 'event body too large', 413);
        }
        $conn = self::header($headers, self::H_CONNECTION);
        $eid = self::header($headers, self::H_EVENT_ID);
        $ts = self::header($headers, self::H_TIMESTAMP);
        $kid = self::header($headers, self::H_KEY_ID);
        $sig = self::header($headers, self::H_SIGNATURE);
        if ($conn !== $connectionId || !preg_match(self::UUID_RE, $eid) || !ctype_digit($ts) || strlen($ts) > 11) {
            throw new ConnectError(ConnectError::INVALID_REQUEST, 'missing or malformed event headers', 401);
        }
        $now ??= time();
        if (abs($now - (int)$ts) > self::SKEW) {
            throw new ConnectError(ConnectError::EXPIRED, 'event timestamp outside the allowed window', 401);
        }
        $key = $keys[$kid] ?? null;
        if (!$key instanceof PublicKey) {
            throw new ConnectError(ConnectError::INVALID_SIGNATURE, 'event signed by an unknown key', 401);
        }
        try {
            $raw = Bytes::fromB64url($sig);
        } catch (ConnectError) {
            $raw = '';
        }
        if (strlen($raw) !== 64 || !$key->verify($raw, self::signingString($conn, $eid, (int)$ts, $sender, $receiver, $body))) {
            throw new ConnectError(ConnectError::INVALID_SIGNATURE, 'event signature does not verify', 401);
        }
        return [$eid, $kid];
    }

    public static function envelope(string $eventType, string $tenant, array|\stdClass $data, string $sender,
                                    ?string $origin = null, ?string $correlationId = null, ?string $causationId = null,
                                    int $hops = 0, ?string $eventId = null, ?int $occurredAt = null, int $version = 1,
                                    ?string $idempotencyKey = null): array
    {
        if (!preg_match(self::EVENT_TYPE_RE, $eventType)) {
            throw new ConnectError(ConnectError::INVALID_REQUEST, 'bad event type');
        }
        $eid = $eventId ?? Bytes::uuid4();
        return ['id' => $eid, 'type' => $eventType, 'version' => $version, 'tenant' => $tenant,
                'data' => $data === [] ? new \stdClass() : $data, 'sender' => $sender, 'origin' => $origin ?? $sender,
                'correlation_id' => $correlationId ?? $eid, 'causation_id' => $causationId ?? '', 'hops' => $hops,
                'idempotency_key' => $idempotencyKey ?? $eid, 'occurred_at' => $occurredAt ?? time()];
    }

    public static function body(array $envelope): string
    {
        return Json::canonical($envelope);
    }

    public static function isConnectionEvent(array $env): bool
    {
        return in_array($env['type'] ?? null, self::CONNECTION_EVENTS, true) && ($env['tenant'] ?? '') === '';
    }

    /**
     * Members the protocol needs; unknown members are ignored. Returns the envelope plus 'loop' => bool
     * (origin is the receiver, or hops >= 4: answer 200 ignored_loop).
     */
    public static function validateEnvelope(mixed $env, string $eventId, string $sender, string $receiver): array
    {
        $e = Json::members($env);
        if ($e === null) {
            throw new ConnectError(ConnectError::INVALID_REQUEST, 'event must be a JSON object');
        }
        if (($e['id'] ?? null) !== $eventId) {
            throw new ConnectError(ConnectError::INVALID_REQUEST, 'event id does not match the signed header');
        }
        if (($e['sender'] ?? null) !== $sender) {
            throw new ConnectError(ConnectError::INVALID_REQUEST, 'event sender does not match the connection');
        }
        if (!is_string($e['type'] ?? null) || !preg_match(self::EVENT_TYPE_RE, $e['type'])) {
            throw new ConnectError(ConnectError::INVALID_REQUEST, 'bad event type');
        }
        if (!is_string($e['tenant'] ?? '')) {
            throw new ConnectError(ConnectError::INVALID_REQUEST, 'tenant must be a string');
        }
        if (array_key_exists('data', $e) && !Json::isObject($e['data']) && $e['data'] !== []) {
            throw new ConnectError(ConnectError::INVALID_REQUEST, 'data must be an object');
        }
        $hops = $e['hops'] ?? 0;
        if (!is_int($hops) || $hops < 0) {
            throw new ConnectError(ConnectError::INVALID_REQUEST, 'hops must be a non-negative integer');
        }
        $e['loop'] = ($e['origin'] ?? null) === $receiver || $hops >= self::MAX_HOPS;
        return $e;
    }

    /** Exponential backoff with full jitter in [50%, 100%] of min(cap, base*2^n). */
    public static function backoffSeconds(int $attempt, int $base = 30, int $cap = 3600, ?callable $rng = null): int
    {
        $ceiling = min($cap, $base * (2 ** max(0, min($attempt, 20))));
        $r = $rng ? (float)$rng() : random_int(0, PHP_INT_MAX) / PHP_INT_MAX;
        return max(1, (int)($ceiling * (0.5 + 0.5 * $r)));
    }
}
