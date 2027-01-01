<?php

declare(strict_types=1);

namespace Agit8or\Connect;

/** Direct profile sync after source, signature, envelope and live tenant-grant validation. */
final class Sync
{
    public static function routes(Catalog $catalog, string $local, string $peer, array $negotiated): array
    {
        $rows = [];
        if ($local === $peer) {
            return [];
        }
        foreach ($catalog->profiles as $pid => $profile) {
            $ext = $profile['extension'];
            if (($negotiated[$ext['name']] ?? null) !== $ext['version']) {
                continue;
            }
            foreach ($profile['events'] as $e) {
                if ($e['sender'] === $peer && $e['receiver'] === $local) {
                    $rows[] = ['profile' => $pid, 'direction' => 'in', 'type' => $e['type']];
                } elseif ($e['sender'] === $local && $e['receiver'] === $peer) {
                    $rows[] = ['profile' => $pid, 'direction' => 'out', 'type' => $e['type']];
                }
            }
        }
        usort($rows, static fn($a, $b) => array_values($a) <=> array_values($b));
        return $rows;
    }

    private static function digest(array $parts): string
    {
        return Bytes::sha256Hex(Json::canonical($parts));
    }

    public static function prepare(Catalog $catalog, array $b, array $e): array
    {
        foreach (['owner_id','connection_id','peer_installation','local_tenant','remote_tenant','local_app','peer_app'] as $k) {
            if (!is_string($b[$k] ?? null) || $b[$k] === '') {
                throw new ConnectError('event_type_not_allowed', 'missing binding', 403);
            }
        }
        if (($b['active'] ?? null) !== true || ($e['tenant'] ?? null) !== $b['remote_tenant'] ||
            ($e['sender'] ?? null) !== $b['peer_installation'] || !is_array($b['scopes'] ?? null) ||
            !in_array('events:publish', $b['scopes'], true) || !is_array($b['inbound_events'] ?? null) ||
            !in_array($e['type'] ?? null, $b['inbound_events'], true) ||
            (array_key_exists('origin', $e) && $e['origin'] !== $e['sender']) ||
            (array_key_exists('hops', $e) && $e['hops'] !== 0)) {
            throw new ConnectError('event_type_not_allowed', 'no active direct route', 403);
        }
        $routes = self::routes($catalog, $b['local_app'], $b['peer_app'], $b['negotiated']);
        $matches = array_values(array_filter($routes, static fn($r) => $r['direction'] === 'in' && $r['type'] === $e['type']));
        if (count($matches) !== 1) {
            throw new ConnectError('event_type_not_allowed', 'expected one negotiated profile', 403);
        }
        $pid = $matches[0]['profile'];
        [$data, $errors] = $catalog->receiveEventData($pid, $e['type'], $e['data'] ?? null);
        if ($errors || !is_string($e['id'] ?? null) || $e['id'] === '' ||
            (array_key_exists('version', $e) && $e['version'] !== 1)) {
            throw new ConnectError('invalid_request', 'invalid profile event');
        }
        $obj = $data['source_id'] ?? $data['incident_id'] ?? $data['device_id'] ?? $data['asset_id'] ?? $data['firewall']['id'] ?? null;
        $rev = $data['revision'] ?? null;
        if (!is_string($obj) || $obj === '' || !is_int($rev) || $rev < 1 || $rev > Json::MAX_SAFE_INTEGER) {
            throw new ConnectError('invalid_request', 'invalid subject or revision');
        }
        $scope = [$b['owner_id'], $b['connection_id'], $b['peer_installation']];
        return ['profile' => $pid, 'type' => $e['type'], 'data' => $data, 'revision' => $rev,
            'event_key' => self::digest([...$scope, $e['id']]),
            'subject_key' => self::digest([...$scope, $b['remote_tenant'], $b['local_tenant'], $pid, $data['schema'], $obj]),
            'payload_hash' => self::digest([$e['type'], $data])];
    }

    /** Caller owns the transaction and rolls it back on every exception. */
    public static function apply(\PDO $db, array $change, callable $apply): string
    {
        $driver = $db->getAttribute(\PDO::ATTR_DRIVER_NAME);
        if (!$db->inTransaction() || !in_array($driver, ['mysql','pgsql','sqlite'], true) ||
            $db->getAttribute(\PDO::ATTR_ERRMODE) !== \PDO::ERRMODE_EXCEPTION) {
            throw new \LogicException('Use an active transaction with PDO exceptions');
        }
        $run = static function (string $sql, array $args) use ($db): \PDOStatement {
            $stmt = $db->prepare($sql);
            $stmt->execute($args);
            return $stmt;
        };
        $lock = $driver === 'sqlite' ? '' : ' FOR UPDATE';
        $receipt = $driver === 'mysql' ? ' ON DUPLICATE KEY UPDATE event_key=event_key' : ' ON CONFLICT (event_key) DO NOTHING';
        $cursor = $driver === 'mysql' ? ' ON DUPLICATE KEY UPDATE subject_key=subject_key' : ' ON CONFLICT (subject_key) DO NOTHING';
        $event = $change['event_key'];
        $subject = $change['subject_key'];
        $hash = $change['payload_hash'];
        $rev = $change['revision'];
        $run('INSERT INTO connect_sync_receipt (event_key,subject_key,payload_hash,outcome,received_at) VALUES (?,?,?,?,?)'.$receipt,
             [$event, $subject, $hash, 'pending', time()]);
        $seen = $run('SELECT subject_key,payload_hash,outcome FROM connect_sync_receipt WHERE event_key=?'.$lock,
                     [$event])->fetch(\PDO::FETCH_ASSOC);
        if (!$seen || $seen['subject_key'] !== $subject || $seen['payload_hash'] !== $hash) {
            throw new ConnectError('conflict', 'event id reused for different content', 409);
        }
        if ($seen['outcome'] !== 'pending') {
            return 'duplicate';
        }
        $run('INSERT INTO connect_sync_cursor (subject_key,revision,payload_hash) VALUES (?,?,?)'.$cursor,
             [$subject, 0, str_repeat('0', 64)]);
        $row = $run('SELECT revision,payload_hash FROM connect_sync_cursor WHERE subject_key=?'.$lock,
                    [$subject])->fetch(\PDO::FETCH_ASSOC);
        if (!$row) {
            throw new \RuntimeException('sync cursor unavailable');
        }
        $last = (int)$row['revision'];
        if ($rev > $last) {
            $apply($change);
            $run('UPDATE connect_sync_cursor SET revision=?,payload_hash=? WHERE subject_key=?', [$rev, $hash, $subject]);
            $result = 'applied';
        } elseif ($rev < $last) {
            $result = 'stale';
        } else {
            $result = $hash === $row['payload_hash'] ? 'unchanged' : 'conflict';
        }
        $run('UPDATE connect_sync_receipt SET outcome=? WHERE event_key=?', [$result, $event]);
        return $result;
    }
}
