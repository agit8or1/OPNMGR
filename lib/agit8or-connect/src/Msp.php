<?php

declare(strict_types=1);

namespace Agit8or\Connect;

/**
 * msp-company/1, msp-site/1, msp-contact/1 and approved members of msp-* events
 * (docs/profiles/MSP_SHARED_CONTRACTS.md). Records are informational: nothing here grants access, matches by name,
 * deletes, merges or starts a remote action. Supply live authorization, the connection's approved fields and only
 * rows the administrator selected for this peer.
 */
final class Msp
{
    public const DIRECTORY_EXTENSION = 'customer-directory';
    public const DIRECTORY_SCOPE = 'customers:discover';
    public const MAX_RECORDS = 500;
    /** kind => [extension, scope, catalog schema, wire schema, list member] */
    public const RESOURCES = [
        'company' => ['msp-company', 'companies:read', 'msp.company-1', 'msp.company/1', 'companies'],
        'site' => ['msp-site', 'sites:read', 'msp.site-1', 'msp.site/1', 'sites'],
        'contact' => ['msp-contact', 'contacts:read', 'msp.contact-1', 'msp.contact/1', 'contacts'],
    ];
    /** Never preselected; each needs its own approval (and step-up) on the sending side. */
    public const SENSITIVE_FIELDS = [
        'msp.contact-1' => ['business_email', 'business_phone'],
        'msp.endpoint.inventory-1' => ['last_user', 'network'],
    ];
    private const KEYS = ['id', 'customer', 'revision'];

    private static function hash(array $parts): string
    {
        return Bytes::sha256Hex(Json::canonical($parts));
    }

    private static function badText(mixed $v): bool
    {
        if (is_string($v)) {
            return preg_match('/[\x00-\x1f\x7f]/u', $v) !== 0;
        }
        if ($v instanceof \stdClass) {
            $v = get_object_vars($v);
        }
        if (is_array($v)) {
            foreach ($v as $k => $x) {
                if (self::badText((string)$k) || self::badText($x)) {
                    return true;
                }
            }
        }
        return false;
    }

    private static function schema(Catalog $catalog, string $name): array
    {
        $s = $catalog->schemas[$name] ?? null;
        if (!is_array($s) || !isset($s['properties'])) {
            throw new ConnectError('invalid_request', 'unknown msp schema');
        }
        return $s;
    }

    private static function approved(array $schema, mixed $approved): array
    {
        $required = $schema['required'] ?? [];
        $optional = array_values(array_diff(array_keys($schema['properties']), $required));
        if (!is_array($approved) || !array_is_list($approved) || count(array_unique($approved, SORT_REGULAR)) !== count($approved)) {
            throw new ConnectError('invalid_request', 'invalid field approval');
        }
        foreach ($approved as $f) {
            if (!is_string($f) || !in_array($f, $optional, true)) {
                throw new ConnectError('invalid_request', 'invalid field approval');
            }
        }
        return $approved;
    }

    /** Keep the required members and those approved for this connection, then validate strictly. */
    public static function selectFields(Catalog $catalog, string $schemaName, mixed $data, array $approved): array
    {
        $schema = self::schema($catalog, $schemaName);
        self::approved($schema, $approved);
        $members = Json::members($data);
        if ($members === null) {
            throw new ConnectError('invalid_request', 'undeclared member');
        }
        foreach (array_keys($members) as $k) {
            if (!array_key_exists((string)$k, $schema['properties'])) {
                throw new ConnectError('invalid_request', 'undeclared member');
            }
        }
        $required = $schema['required'] ?? [];
        $out = [];
        foreach ($members as $k => $v) {
            if (in_array((string)$k, $required, true) || in_array((string)$k, $approved, true)) {
                $out[(string)$k] = $v;
            }
        }
        if (Catalog::schemaErrors($schema, $out, $catalog->schemas) !== [] || self::badText($out)) {
            throw new ConnectError('invalid_request', 'invalid record');
        }
        return $out;
    }

    private static function resource(string $kind): array
    {
        if (!isset(self::RESOURCES[$kind])) {
            throw new ConnectError('invalid_request', 'unknown msp resource');
        }
        return self::RESOURCES[$kind];
    }

    private static function available(string $kind, mixed $negotiated, mixed $scopes): void
    {
        [$ext, $scope] = self::resource($kind);
        $ok = is_array($negotiated) && is_array($scopes);
        foreach ([[$ext, $scope], [self::DIRECTORY_EXTENSION, self::DIRECTORY_SCOPE]] as [$name, $need]) {
            $ok = $ok && ($negotiated[$name] ?? null) === 1 && in_array($need, $scopes, true);
        }
        if (!$ok) {
            throw new ConnectError('insufficient_scope', 'msp records unavailable', 403);
        }
    }

    private static function parentOf(string $kind, array $row): mixed
    {
        return $kind === 'company' ? $row['id'] : $row['customer'];
    }

    /** Serve GET {api_base}/companies, /sites or /contacts after DPoP authentication and live connection checks. */
    public static function export(Catalog $catalog, string $kind, mixed $negotiated, mixed $scopes, array $approved,
                                  mixed $selection, mixed $rows): array
    {
        self::available($kind, $negotiated, $scopes);
        [, , $schemaName, $wire, $member] = self::resource($kind);
        self::approved(self::schema($catalog, $schemaName), $approved);
        if (!is_array($selection) || !array_is_list($selection)) {
            throw new ConnectError('invalid_request', 'invalid directory selection');
        }
        foreach ($selection as $s) {
            if (!is_string($s)) {
                throw new ConnectError('invalid_request', 'invalid directory selection');
            }
        }
        if (!is_array($rows) || !array_is_list($rows) || count($rows) > self::MAX_RECORDS) {
            throw new ConnectError('invalid_request', 'expected at most ' . self::MAX_RECORDS . ' records');
        }
        $seen = $out = [];
        foreach ($rows as $row) {
            $clean = self::selectFields($catalog, $schemaName, $row, $approved);
            if (!in_array(self::parentOf($kind, $clean), $selection, true)) {
                throw new ConnectError('invalid_request', 'record outside the directory selection');
            }
            if (isset($seen[$clean['id']])) {
                throw new ConnectError('invalid_request', 'duplicate record id');
            }
            $seen[$clean['id']] = true;
            $out[] = $clean;
        }
        $fields = $approved;
        sort($fields, SORT_STRING);
        return ['schema' => $wire, 'fields' => $fields, $member => $out];
    }

    private static function planRows(Catalog $catalog, string $kind, array $b, mixed $response): array
    {
        $scope = [$b['owner_id'] ?? null, $b['connection_id'] ?? null, $b['peer_installation'] ?? null];
        foreach ($scope as $v) {
            if (($b['active'] ?? null) !== true || !is_string($v) || $v === '') {
                throw new ConnectError('invalid_request', 'inactive msp connection', 403);
            }
        }
        self::available($kind, $b['negotiated'] ?? null, $b['scopes'] ?? null);
        [, , $schemaName, $wire, $member] = self::resource($kind);
        $schema = self::schema($catalog, $schemaName);
        $approved = self::approved($schema, $b['fields'] ?? null);
        $members = Json::members($response);
        if ($members === null || ($members['schema'] ?? null) !== $wire) {
            throw new ConnectError('invalid_request', 'invalid msp response');
        }
        $rows = $members[$member] ?? null;
        if (!is_array($rows) || !array_is_list($rows) || count($rows) > self::MAX_RECORDS) {
            throw new ConnectError('invalid_request', 'expected at most ' . self::MAX_RECORDS . ' records');
        }
        $seen = $out = [];
        foreach ($rows as $row) {
            $clean = self::selectFields($catalog, $schemaName, Catalog::stripUnknown($schema, $row, $catalog->schemas), $approved);
            if (isset($seen[$clean['id']])) {
                throw new ConnectError('invalid_request', 'duplicate record id');
            }
            $seen[$clean['id']] = true;
            $out[] = $clean;
        }
        return [$scope, $out];
    }

    /** $lookup($parentKey) returns the customer-directory link or null; $lookup($key) the record link or null. */
    public static function preview(Catalog $catalog, string $kind, array $b, mixed $response, callable $lookup): array
    {
        [$scope, $rows] = self::planRows($catalog, $kind, $b, $response);
        $plan = [];
        foreach ($rows as $row) {
            $key = self::hash([...$scope, $kind, $row['id']]);
            $parentKey = self::hash([...$scope, self::parentOf($kind, $row)]);
            $parent = $lookup($parentKey);
            $link = $lookup($key);
            $fields = array_values(array_diff(array_keys($row), self::KEYS));
            sort($fields, SORT_STRING);
            $local = $link !== null ? (Json::members($link['local'] ?? null) ?? []) : [];
            $last = $link !== null ? (Json::members($link['last'] ?? null) ?? []) : [];
            $changes = [];
            $states = [];
            foreach ($fields as $f) {
                $remote = Json::canonical($row[$f]);
                if ($link === null) {
                    $state = 'new';
                } elseif ($remote === Json::canonical($local[$f] ?? null)) {
                    $state = 'unchanged';
                } elseif (Json::canonical($local[$f] ?? null) === Json::canonical($last[$f] ?? null)) {
                    $state = 'update';
                } else {
                    $state = 'conflict';
                }
                $states[$state] = true;
                $changes[] = ['field' => $f, 'remote' => $row[$f], 'state' => $state];
            }
            if ($parent === null) {
                $action = 'needs_parent';
            } elseif ($link === null) {
                $action = 'new';
            } elseif ($row['revision'] < $link['revision']) {
                $action = 'stale';
            } elseif (isset($states['conflict']) || ($row['revision'] === $link['revision'] && isset($states['update']))) {
                $action = 'conflict';
            } elseif (isset($states['update'])) {
                $action = 'update';
            } else {
                $action = 'unchanged';
            }
            $summary = null;
            if ($link !== null) {
                $summary = [$link['local_id'], $link['revision'], array_map(
                    static fn($f) => [$f, $local[$f] ?? null, $last[$f] ?? null], $fields)];
            }
            $parentId = $parent !== null ? $parent['local_id'] : null;
            $plan[] = ['id' => $row['id'], 'parent' => self::parentOf($kind, $row), 'revision' => $row['revision'],
                'key' => $key, 'parent_key' => $parentKey, 'action' => $action,
                'local_id' => $link !== null ? $link['local_id'] : null, 'parent_local_id' => $parentId,
                'changes' => $changes, 'review' => self::hash([$key, $parentKey, $parentId, $row, $summary])];
        }
        return $plan;
    }

    /** Run under host lock. $write persists the record, its link and the audit entry in one transaction. */
    public static function apply(Catalog $catalog, string $kind, array $b, mixed $response, callable $lookup,
                                 mixed $decision, callable $write): string
    {
        if (Json::members($decision) === null) {
            throw new ConnectError('invalid_request', 'invalid decision');
        }
        $decision = Json::members($decision);
        $action = $decision['action'] ?? null;
        $chosen = $decision['fields'] ?? [];
        if ($action === 'skip') {
            return 'skipped';
        }
        foreach (self::preview($catalog, $kind, $b, $response, $lookup) as $row) {
            if ($row['review'] !== ($decision['review'] ?? null)) {
                continue;
            }
            $changed = [];
            foreach ($row['changes'] as $c) {
                if ($c['state'] !== 'unchanged') {
                    $changed[] = $c['field'];
                }
            }
            $valid = is_array($chosen) && array_is_list($chosen) && count(array_unique($chosen, SORT_REGULAR)) === count($chosen);
            foreach (($valid ? $chosen : []) as $f) {
                $valid = $valid && is_string($f) && in_array($f, $changed, true);
            }
            $target = $decision['local_id'] ?? null;
            if ($action === 'create' && $row['action'] === 'new' && $kind !== 'company') {
                $write('create', $row, null, $changed);
                return 'applied';
            }
            if ($action === 'link' && $row['action'] === 'new' && $valid && is_string($target) && $target !== '' &&
                ($kind !== 'company' || $target === $row['parent_local_id'])) {
                $write('link', $row, $target, $chosen);
                return 'applied';
            }
            if ($action === 'update' && in_array($row['action'], ['update', 'conflict'], true) && $valid && $chosen !== []) {
                $write('update', $row, $row['local_id'], $chosen);
                return 'applied';
            }
        }
        throw new ConnectError('conflict', 'refresh msp preview', 409);
    }
}
