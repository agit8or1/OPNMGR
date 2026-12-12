<?php

declare(strict_types=1);

namespace Agit8or\Connect;

/**
 * Agit8or application catalog for PHP hosts (docs/catalog/CATALOG.md): load, validate, verify a release
 * (pinned manifest digest or Ed25519 signature by a host-configured key), review capability expansions, and
 * validate profile event data. A port of python/agit8or_connect/catalog.py.
 *
 * The catalog is untrusted descriptive data: nothing read from it grants a scope, approves a connection, adds
 * an address or changes a connection. Hosts bundle a release, never fetch one at run time.
 */
final class Catalog
{
    public const MANIFEST = 'manifest.json';
    public const SIGNATURE = 'manifest.sig.json';
    public const MANIFEST_SCHEMA = 'agit8or-catalog/manifest/1';
    public const SIGNATURE_SCHEMA = 'agit8or-catalog/signature/1';
    public const MAX_FILE_BYTES = 262144;
    private const STATUS_RANK = ['unsupported' => 0, 'deprecated' => 1, 'planned' => 2, 'preview' => 3, 'available' => 4];
    private const SAFE_PATH = '/^[a-z0-9][A-Za-z0-9._\/-]{0,200}\.json$/D';
    private const KNOWN = ['$schema', '$id', '$ref', 'title', 'description', 'type', 'const', 'enum', 'pattern', 'minLength',
        'maxLength', 'minimum', 'maximum', 'items', 'minItems', 'maxItems', 'uniqueItems', 'required', 'properties',
        'additionalProperties', 'maxProperties', 'anyOf', 'examples', 'x-note'];

    /** @param array<string,array> $applications @param array<string,array> $profiles @param array<string,array> $schemas */
    private function __construct(public readonly string $root, public readonly array $applications,
                                 public readonly array $profiles, public readonly array $schemas, public readonly string $version)
    {
    }

    private static function fail(string $code, string $message): ConnectError
    {
        return new ConnectError($code, $message, 400);
    }

    // --- schema validation (same subset as the Python module) -----------------------------------

    private static function typeOk(string $t, mixed $v): bool
    {
        return match ($t) {
            'object' => Json::isObject($v) || $v instanceof \stdClass || $v === [],
            'array' => is_array($v) && array_is_list($v),
            'string' => is_string($v),
            'boolean' => is_bool($v),
            'integer' => is_int($v),
            'number' => is_int($v) || is_float($v),
            'null' => $v === null,
            default => false,
        };
    }

    /** @return string[] */
    public static function schemaErrors(array $schema, mixed $value, array $schemas, string $path = '$'): array
    {
        $unknown = array_diff(array_keys($schema), self::KNOWN);
        if ($unknown) {
            return ["{$path}: schema uses unsupported keyword(s) " . implode(',', $unknown)];
        }
        $errs = [];
        if (isset($schema['$ref'])) {
            if (!isset($schemas[$schema['$ref']])) {
                return ["{$path}: unknown schema reference {$schema['$ref']}"];
            }
            $errs = array_merge($errs, self::schemaErrors($schemas[$schema['$ref']], $value, $schemas, $path));
        }
        if (isset($schema['anyOf'])) {
            $any = false;
            foreach ($schema['anyOf'] as $s) {
                if (!self::schemaErrors($s, $value, $schemas, $path)) {
                    $any = true;
                    break;
                }
            }
            if (!$any) {
                $errs[] = "{$path}: matches none of anyOf";
            }
        }
        if (array_key_exists('type', $schema)) {
            $ts = (array)$schema['type'];
            $ok = false;
            foreach ($ts as $t) {
                $ok = $ok || self::typeOk($t, $value);
            }
            // A JSON object decoded as an empty PHP array is ambiguous: accept it for either container type.
            if (!$ok) {
                return array_merge($errs, ["{$path}: expected " . implode('|', $ts)]);
            }
        }
        if (array_key_exists('const', $schema) && $value !== $schema['const']) {
            $errs[] = "{$path}: expected " . json_encode($schema['const']);
        }
        if (isset($schema['enum']) && !in_array($value, $schema['enum'], true)) {
            $errs[] = "{$path}: not in enum";
        }
        if (is_string($value)) {
            if (isset($schema['pattern']) && !preg_match('/' . str_replace('/', '\/', $schema['pattern']) . '/u', $value)) {
                $errs[] = "{$path}: does not match {$schema['pattern']}";
            }
            $len = mb_strlen($value);
            if ($len < ($schema['minLength'] ?? 0) || $len > ($schema['maxLength'] ?? PHP_INT_MAX)) {
                $errs[] = "{$path}: length {$len} out of range";
            }
        }
        if (is_int($value) || is_float($value)) {
            if (isset($schema['minimum']) && $value < $schema['minimum']) {
                $errs[] = "{$path}: below minimum";
            }
            if (isset($schema['maximum']) && $value > $schema['maximum']) {
                $errs[] = "{$path}: above maximum";
            }
        }
        if (is_array($value) && array_is_list($value)) {
            $n = count($value);
            if ($n < ($schema['minItems'] ?? 0) || $n > ($schema['maxItems'] ?? PHP_INT_MAX)) {
                $errs[] = "{$path}: {$n} items out of range";
            }
            if (!empty($schema['uniqueItems']) && count(array_unique(array_map(fn($x) => Json::canonical($x), $value))) !== $n) {
                $errs[] = "{$path}: items not unique";
            }
            if (isset($schema['items'])) {
                foreach ($value as $i => $item) {
                    $errs = array_merge($errs, self::schemaErrors($schema['items'], $item, $schemas, "{$path}[{$i}]"));
                }
            }
        }
        $members = Json::members($value);
        if ($members !== null || $value instanceof \stdClass) {
            $members ??= [];
            if (count($members) > ($schema['maxProperties'] ?? PHP_INT_MAX)) {
                $errs[] = "{$path}: too many members";
            }
            foreach ($schema['required'] ?? [] as $r) {
                if (!array_key_exists($r, $members)) {
                    $errs[] = "{$path}: missing {$r}";
                }
            }
            $props = $schema['properties'] ?? [];
            $extra = $schema['additionalProperties'] ?? true;
            foreach ($members as $k => $v) {
                if (array_key_exists($k, $props)) {
                    $errs = array_merge($errs, self::schemaErrors($props[$k], $v, $schemas, "{$path}.{$k}"));
                } elseif ($extra === false) {
                    $errs[] = "{$path}: unexpected member {$k}";
                } elseif (is_array($extra)) {
                    $errs = array_merge($errs, self::schemaErrors($extra, $v, $schemas, "{$path}.{$k}"));
                }
            }
        }
        return $errs;
    }

    /** A copy without object members the schema does not declare (receivers: PROTOCOL.md §3). */
    public static function stripUnknown(array $schema, mixed $value, array $schemas): mixed
    {
        while (isset($schema['$ref'], $schemas[$schema['$ref']])) {
            $ref = $schema['$ref'];
            unset($schema['$ref']);
            $schema = array_merge($schemas[$ref], $schema);
        }
        $m = Json::members($value);
        if ($m !== null) {
            $props = $schema['properties'] ?? [];
            $extra = $schema['additionalProperties'] ?? true;
            $out = [];
            foreach ($m as $k => $v) {
                if (array_key_exists($k, $props)) {
                    $out[$k] = self::stripUnknown($props[$k], $v, $schemas);
                } elseif ($extra === false) {
                    continue;
                } elseif (is_array($extra)) {
                    $out[$k] = self::stripUnknown($extra, $v, $schemas);
                } else {
                    $out[$k] = $v;
                }
            }
            return $out === [] ? new \stdClass() : $out;
        }
        if (is_array($value) && array_is_list($value) && isset($schema['items']) && is_array($schema['items'])) {
            return array_map(fn($v) => self::stripUnknown($schema['items'], $v, $schemas), $value);
        }
        return $value;
    }

    // --- loading ----------------------------------------------------------------------------------

    private static function readJson(string $path): mixed
    {
        $size = @filesize($path);
        if ($size === false) {
            throw self::fail('catalog_malformed', basename($path) . ' unreadable');
        }
        if ($size > self::MAX_FILE_BYTES) {
            throw self::fail('catalog_file_too_large', basename($path) . " is {$size} bytes");
        }
        try {
            return Json::decode((string)file_get_contents($path));
        } catch (ConnectError) {
            throw self::fail('catalog_malformed', basename($path) . ' is not valid JSON');
        }
    }

    /** @return string[] */
    public static function files(string $root): array
    {
        $out = [];
        $it = new \RecursiveIteratorIterator(new \RecursiveDirectoryIterator($root, \FilesystemIterator::SKIP_DOTS));
        foreach ($it as $f) {
            $rel = str_replace(DIRECTORY_SEPARATOR, '/', substr($f->getPathname(), strlen(rtrim($root, '/')) + 1));
            if ($rel === self::MANIFEST || $rel === self::SIGNATURE || str_ends_with($rel, '.md')) {
                continue;
            }
            if (!preg_match(self::SAFE_PATH, $rel)) {
                throw self::fail('catalog_unsafe_path', "{$rel}: only .json files with safe names are allowed");
            }
            $out[] = $rel;
        }
        sort($out, SORT_STRING);
        return $out;
    }

    public static function load(string $root): self
    {
        $schemas = [];
        foreach (self::files($root) as $rel) {
            if (str_starts_with($rel, 'schemas/') && str_ends_with($rel, '.schema.json')) {
                $schemas[substr(basename($rel), 0, -strlen('.schema.json'))] = self::toArray(self::readJson("{$root}/{$rel}"));
            }
        }
        foreach (['Application', 'IntegrationProfile', 'Manifest'] as $need) {
            if (!isset($schemas[$need])) {
                throw self::fail('catalog_incomplete', "schemas/{$need}.schema.json missing");
            }
        }
        $apps = [];
        $profiles = [];
        foreach (self::files($root) as $rel) {
            if (str_starts_with($rel, 'applications/')) {
                $doc = self::readJson("{$root}/{$rel}");
                $errs = self::schemaErrors($schemas['Application'], $doc, $schemas);
                if ($errs) {
                    throw self::fail('catalog_invalid', "{$rel}: " . implode('; ', array_slice($errs, 0, 5)));
                }
                if ($rel !== "applications/{$doc['id']}.json") {
                    throw self::fail('catalog_invalid', "{$rel}: file name must be applications/{$doc['id']}.json");
                }
                $apps[$doc['id']] = $doc;
            } elseif (str_starts_with($rel, 'integration-profiles/')) {
                $doc = self::readJson("{$root}/{$rel}");
                $errs = self::schemaErrors($schemas['IntegrationProfile'], $doc, $schemas);
                if ($errs) {
                    throw self::fail('catalog_invalid', "{$rel}: " . implode('; ', array_slice($errs, 0, 5)));
                }
                $profiles[$doc['id']] = $doc;
            }
        }
        self::checkConsistency($apps, $profiles, $schemas);
        $version = '';
        if (is_file("{$root}/" . self::MANIFEST)) {
            $version = (string)(self::readJson("{$root}/" . self::MANIFEST)['catalog_version'] ?? '');
        }
        return new self($root, $apps, $profiles, $schemas, $version);
    }

    /** Schemas are plain data: convert stdClass leaves (empty objects) to arrays for keyword lookup. */
    private static function toArray(mixed $v): mixed
    {
        if ($v instanceof \stdClass) {
            return array_map([self::class, 'toArray'], get_object_vars($v));
        }
        return is_array($v) ? array_map([self::class, 'toArray'], $v) : $v;
    }

    private static function checkConsistency(array $apps, array $profiles, array $schemas): void
    {
        $seen = [];
        foreach ($apps as $id => $app) {
            foreach (array_merge([$id], array_map('strtolower', $app['aliases'] ?? [])) as $name) {
                if (isset($seen[$name]) && $seen[$name] !== $id) {
                    throw self::fail('catalog_invalid', "identifier {$name} used by {$seen[$name]} and {$id}");
                }
                $seen[$name] = $id;
            }
            $c = $app['connect'] ?? [];
            if (in_array($c['status'] ?? '', ['planned', 'unsupported', 'deprecated'], true)) {
                foreach (array_merge($c['scopes'] ?? [], $c['events'] ?? [], $c['profiles'] ?? []) as $item) {
                    if (in_array($item['status'] ?? '', ['available', 'preview'], true)) {
                        throw self::fail('catalog_invalid', "{$id}: an item is advertised as usable but Connect is {$c['status']}");
                    }
                }
                if (in_array($c['quick_connect'] ?? '', ['available', 'preview'], true)) {
                    throw self::fail('catalog_invalid', "{$id}: Quick Connect advertised without Connect support");
                }
            }
            foreach ($c['profiles'] ?? [] as $p) {
                if (!isset($profiles[$p['id']]) || !in_array($id, $profiles[$p['id']]['applications'], true)) {
                    throw self::fail('catalog_invalid', "{$id}: unknown or non-participating profile {$p['id']}");
                }
            }
        }
        foreach ($profiles as $pid => $prof) {
            foreach ($prof['applications'] as $a) {
                if (!isset($apps[$a])) {
                    throw self::fail('catalog_invalid', "{$pid}: unknown application {$a}");
                }
            }
            foreach ($prof['events'] as $ev) {
                if (!isset($schemas[$ev['data_schema']])) {
                    throw self::fail('catalog_invalid', "{$pid}: {$ev['type']} data schema missing");
                }
            }
        }
    }

    public function application(string $idOrAlias): ?array
    {
        $key = strtolower(trim($idOrAlias));
        if (isset($this->applications[$key])) {
            return $this->applications[$key];
        }
        foreach ($this->applications as $app) {
            if (in_array($key, array_map('strtolower', $app['aliases'] ?? []), true)) {
                return $app;
            }
        }
        return null;
    }

    private function dataSchema(string $profileId, string $eventType): ?array
    {
        foreach ($this->profiles[$profileId]['events'] ?? [] as $ev) {
            if ($ev['type'] === $eventType) {
                return ['$ref' => $ev['data_schema']];
            }
        }
        return null;
    }

    /** SENDER check: exact match, no undeclared member. */
    public function validateEventData(string $profileId, string $eventType, mixed $data): array
    {
        $s = $this->dataSchema($profileId, $eventType);
        return $s === null ? ["{$eventType} is not an event type of {$profileId}"] : self::schemaErrors($s, $data, $this->schemas);
    }

    /** RECEIVER check: drop undeclared members (never stored), then validate. @return array{0: mixed, 1: string[]} */
    public function receiveEventData(string $profileId, string $eventType, mixed $data): array
    {
        $s = $this->dataSchema($profileId, $eventType);
        if ($s === null) {
            return [null, ["{$eventType} is not an event type of {$profileId}"]];
        }
        $clean = self::stripUnknown($s, $data, $this->schemas);
        return [$clean, self::schemaErrors($s, $clean, $this->schemas)];
    }

    // --- releases ---------------------------------------------------------------------------------

    public static function manifestDigest(mixed $manifest): string
    {
        return Bytes::sha256Hex(Json::canonical($manifest));
    }

    /**
     * Verify a release before use. Needs a trust anchor configured by the host: a pinned manifest digest and/or
     * trusted release keys ([kid => PublicKey]). Every file must match the manifest; the version must not be
     * older than $minVersion (rollback guard).
     */
    public static function verifyRelease(string $root, array $trustedKeys = [], ?string $pinnedManifestSha256 = null,
                                         ?string $minVersion = null): self
    {
        if (!$trustedKeys && !$pinnedManifestSha256) {
            throw self::fail('catalog_untrusted', 'no trusted release key and no pinned manifest digest configured');
        }
        if (!is_file("{$root}/" . self::MANIFEST)) {
            throw self::fail('catalog_unsigned', 'manifest.json missing');
        }
        $manifest = self::readJson("{$root}/" . self::MANIFEST);
        $digest = self::manifestDigest($manifest);
        $trusted = false;
        if ($pinnedManifestSha256) {
            if (!hash_equals(strtolower($pinnedManifestSha256), $digest)) {
                throw self::fail('catalog_digest_mismatch', 'manifest does not match the pinned digest');
            }
            $trusted = true;
        }
        if ($trustedKeys && !$trusted) {
            if (!is_file("{$root}/" . self::SIGNATURE)) {
                throw self::fail('catalog_unsigned', 'manifest.sig.json missing');
            }
            $sig = Json::members(self::readJson("{$root}/" . self::SIGNATURE)) ?? [];
            if (($sig['schema'] ?? null) !== self::SIGNATURE_SCHEMA || ($sig['alg'] ?? null) !== 'EdDSA') {
                throw self::fail('catalog_bad_signature', 'signature document malformed or not EdDSA');
            }
            $key = $trustedKeys[(string)($sig['kid'] ?? '')] ?? null;
            if (!$key instanceof PublicKey) {
                throw self::fail('catalog_bad_signature', 'signed by a key that is not trusted');
            }
            if (($sig['manifest_sha256'] ?? null) !== $digest) {
                throw self::fail('catalog_bad_signature', 'signature names a different manifest');
            }
            try {
                $raw = Bytes::fromB64url((string)($sig['signature'] ?? ''));
            } catch (ConnectError) {
                $raw = '';
            }
            if (!$key->verify($raw, Json::canonical($manifest))) {
                throw self::fail('catalog_bad_signature', 'signature does not verify');
            }
        }
        $schemas = ['Manifest' => self::toArray(self::readJson("{$root}/schemas/Manifest.schema.json"))];
        $errs = self::schemaErrors($schemas['Manifest'], $manifest, $schemas);
        if ($errs) {
            throw self::fail('catalog_invalid', 'manifest: ' . implode('; ', array_slice($errs, 0, 5)));
        }
        $listed = [];
        foreach ($manifest['files'] as $f) {
            $listed[$f['path']] = $f['sha256'];
        }
        $actual = self::files($root);
        $names = array_keys($listed);
        sort($names, SORT_STRING);
        if ($names !== $actual) {
            throw self::fail('catalog_files_mismatch', 'files differ from the manifest');
        }
        foreach ($listed as $rel => $want) {
            if (!hash_equals($want, hash_file('sha256', "{$root}/{$rel}"))) {
                throw self::fail('catalog_files_mismatch', "{$rel} changed after signing");
            }
        }
        if ($minVersion !== null && version_compare(self::ver($manifest['catalog_version']), self::ver($minVersion), '<')) {
            throw self::fail('catalog_rollback', "{$manifest['catalog_version']} is older than {$minVersion}");
        }
        return self::load($root);
    }

    private static function ver(string $v): string
    {
        if (!preg_match('/^\d+\.\d+\.\d+$/D', $v)) {
            throw self::fail('catalog_invalid', "catalog version {$v} is not MAJOR.MINOR.PATCH");
        }
        return $v;
    }

    /** What a newer catalog claims that the older one did not (show before accepting an upgrade). */
    public static function capabilityExpansions(self $old, self $new): array
    {
        $r = self::STATUS_RANK;
        $out = [];
        foreach ($new->applications as $id => $app) {
            $before = $old->applications[$id] ?? null;
            if ($before === null) {
                $out[] = "{$id}: new application ({$app['status']})";
                continue;
            }
            if ($r[$app['status']] > $r[$before['status']]) {
                $out[] = "{$id}: status {$before['status']} -> {$app['status']}";
            }
            $nc = $app['connect'] ?? [];
            $oc = $before['connect'] ?? [];
            foreach (['status', 'quick_connect'] as $f) {
                if (isset($nc[$f], $r[$nc[$f]]) && $r[$nc[$f]] > ($r[$oc[$f] ?? ''] ?? 0)) {
                    $out[] = "{$id}: connect.{$f} " . ($oc[$f] ?? 'none') . " -> {$nc[$f]}";
                }
            }
            foreach (['scopes' => 'scope', 'events' => 'type', 'profiles' => 'id'] as $kind => $key) {
                $prev = [];
                foreach ($oc[$kind] ?? [] as $i) {
                    $prev[$i[$key]] = $i;
                }
                foreach ($nc[$kind] ?? [] as $i) {
                    $p = $prev[$i[$key]] ?? null;
                    if ($p === null) {
                        $out[] = "{$id}: new " . substr($kind, 0, -1) . " {$i[$key]} ({$i['status']})";
                    } elseif (($r[$i['status']] ?? 0) > ($r[$p['status']] ?? 0)) {
                        $out[] = "{$id}: " . substr($kind, 0, -1) . " {$i[$key]} {$p['status']} -> {$i['status']}";
                    }
                    if ($kind === 'scopes' && $p !== null && ($i['risk'] ?? null) !== ($p['risk'] ?? null)) {
                        $out[] = "{$id}: scope {$i[$key]} risk {$p['risk']} -> {$i['risk']}";
                    }
                }
            }
        }
        foreach (array_keys($new->profiles) as $pid) {
            if (!isset($old->profiles[$pid])) {
                $out[] = "new integration profile {$pid}";
            }
        }
        return $out;
    }
}
