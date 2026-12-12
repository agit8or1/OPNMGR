<?php

declare(strict_types=1);

namespace Agit8or\Connect;

/** Hash-chained audit records (PROTOCOL.md §14). */
final class Audit
{
    public const GENESIS = '0000000000000000000000000000000000000000000000000000000000000000';

    public static function entryHash(string $prevHash, array|\stdClass $record): string
    {
        return Bytes::sha256Hex(Json::canonical(['prev' => $prevHash, 'record' => $record]));
    }

    /**
     * @param array<int, array{0: array|\stdClass, 1: string, 2: string}> $entries [record, stored prev, stored hash]
     * @return int|null index of the first broken entry, or null when intact
     */
    public static function verifyChain(array $entries, string $startPrev = self::GENESIS): ?int
    {
        $prev = $startPrev;
        foreach (array_values($entries) as $i => [$record, $storedPrev, $storedHash]) {
            if ($storedPrev !== $prev || self::entryHash($prev, $record) !== $storedHash) {
                return $i;
            }
            $prev = $storedHash;
        }
        return null;
    }

    public const TYP_CHECKPOINT = 'audit-checkpoint+jwt';
    public const EXPORT_FORMAT = 'agit8or-connect-audit-export/1';

    public static function signCheckpoint(PrivateKey $key, string $issuer, int $seq, string $headHash, ?int $now = null): string
    {
        if ($seq < 1 || !preg_match('/^[0-9a-f]{64}$/D', $headHash)) {
            throw new \InvalidArgumentException('checkpoint needs a positive seq and a SHA-256 hex hash');
        }
        return Jws::sign($key, ['alg' => 'EdDSA', 'typ' => self::TYP_CHECKPOINT, 'kid' => Keys::thumbprint($key)],
            ['iss' => $issuer, 'seq' => $seq, 'hash' => $headHash, 'iat' => $now ?? time()]);
    }

    public static function verifyCheckpoint(mixed $token, PublicKey $key, string $issuer): array
    {
        $c = Jws::verify($token, $key, typ: self::TYP_CHECKPOINT, issuer: $issuer, required: ['iss', 'seq', 'hash', 'iat']);
        if (!is_int($c['seq'] ?? null) || $c['seq'] < 1 || !preg_match('/^[0-9a-f]{64}$/D', (string)($c['hash'] ?? ''))) {
            throw new ConnectError(ConnectError::INVALID_REQUEST, 'checkpoint claims malformed', 400);
        }
        return $c;
    }

    public static function exportBundle(array $entries, string $checkpointJws, string $issuer, string $startPrev = self::GENESIS,
                                        int $startSeq = 1): array
    {
        return ['format' => self::EXPORT_FORMAT, 'issuer' => $issuer, 'start_seq' => $startSeq, 'start_prev' => $startPrev,
                'entries' => array_values($entries), 'checkpoint' => $checkpointJws];
    }

    /**
     * Format, contiguous seq, every hash, the final hash equals the signed checkpoint, and every known checkpoint
     * inside the range matches. Returns ['seq', 'hash', 'count']; throws audit_invalid.
     */
    public static function verifyExport(mixed $bundle, PublicKey $key, string $issuer, array $knownCheckpoints = []): array
    {
        $bad = static fn(string $m) => new ConnectError('audit_invalid', $m, 400);
        $b = Json::members($bundle);
        if ($b === null || ($b['format'] ?? null) !== self::EXPORT_FORMAT) {
            throw $bad('not an audit export');
        }
        if (($b['issuer'] ?? null) !== $issuer) {
            throw $bad('export from another installation');
        }
        $entries = $b['entries'] ?? [];
        if (!is_array($entries) || $entries === []) {
            throw $bad('empty export');
        }
        $seq0 = $b['start_seq'] ?? null;
        if (!is_int($seq0) || $seq0 < 1) {
            throw $bad('start_seq malformed');
        }
        if ($seq0 === 1 && ($b['start_prev'] ?? null) !== self::GENESIS) {
            throw $bad('an export from the start must begin at the genesis hash');
        }
        foreach (array_values($entries) as $i => $e) {
            if (($e['seq'] ?? null) !== $seq0 + $i) {
                throw $bad("entry {$i} out of sequence");
            }
        }
        $broken = self::verifyChain(array_map(fn($e) => [$e['record'], $e['prev_hash'], $e['hash']], $entries), $b['start_prev'] ?? self::GENESIS);
        if ($broken !== null) {
            throw $bad('chain broken at seq ' . ($seq0 + $broken));
        }
        try {
            $cp = self::verifyCheckpoint($b['checkpoint'] ?? '', $key, $issuer);
        } catch (ConnectError) {
            throw $bad('checkpoint does not verify');
        }
        $last = $entries[count($entries) - 1];
        if ($cp['seq'] !== $last['seq'] || $cp['hash'] !== $last['hash']) {
            throw $bad('export does not end at its signed checkpoint');
        }
        $bySeq = [];
        foreach ($entries as $e) {
            $bySeq[$e['seq']] = $e['hash'];
        }
        foreach ($knownCheckpoints as $k) {
            if (isset($bySeq[$k['seq']]) && $bySeq[$k['seq']] !== $k['hash']) {
                throw $bad("history differs from the published checkpoint at seq {$k['seq']}");
            }
            if ($seq0 - 1 === $k['seq'] && ($b['start_prev'] ?? null) !== $k['hash']) {
                throw $bad('export does not continue from the published checkpoint');
            }
        }
        return ['seq' => $last['seq'], 'hash' => $last['hash'], 'count' => count($entries)];
    }
}
