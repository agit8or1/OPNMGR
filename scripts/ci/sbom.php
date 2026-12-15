<?php
/**
 * Software bill of materials (3.94.0): CycloneDX 1.5 JSON for OPNManager, written to argument 1 (default sbom.cdx.json).
 *
 * Components, each with version, licence and a package URL where one exists:
 *   - Composer packages from composer.lock                        (scope: required - shipped and loaded at runtime)
 *   - front-end libraries vendored in assets/vendor/<name>-<ver>   (scope: required - served to browsers; assets/vendor/SOURCES.json)
 *   - the agit8or-connect SDK vendored in lib/agit8or-connect      (scope: required; upstream commit from PIN.json)
 *   - npm packages from package-lock.json                         (scope: excluded - development tools only, not deployed)
 * Built from lockfiles and the tree only: no network access, no new dependency. CI uploads it with each run.
 */
if (PHP_SAPI !== 'cli') {
    exit(1);
}
$root = dirname(__DIR__, 2);
$out = $argv[1] ?? $root . '/sbom.cdx.json';
$version = trim((string)@file_get_contents($root . '/VERSION')) ?: '0.0.0';
$components = [];
$lic = fn(?array $ids) => array_map(fn($id) => ['license' => ['id' => $id]], array_values(array_filter($ids ?? [])));

$lock = json_decode((string)@file_get_contents($root . '/composer.lock'), true);
if (!is_array($lock)) {
    fwrite(STDERR, "sbom: composer.lock missing or unreadable\n");
    exit(2);
}
foreach (['packages' => 'required', 'packages-dev' => 'excluded'] as $section => $scope) {
    foreach ($lock[$section] ?? [] as $p) {
        $v = ltrim((string)$p['version'], 'v');
        $components[] = ['type' => 'library', 'bom-ref' => "pkg:composer/{$p['name']}@{$v}", 'name' => $p['name'], 'version' => $v,
            'scope' => $scope, 'purl' => "pkg:composer/{$p['name']}@{$v}", 'licenses' => $lic($p['license'] ?? []),
            'hashes' => isset($p['dist']['shasum']) && $p['dist']['shasum'] !== '' ? [['alg' => 'SHA-1', 'content' => $p['dist']['shasum']]] : []];
    }
}

// Licence, package URL and upstream hash of each vendored library come from assets/vendor/SOURCES.json, whose per-file
// hashes tests/code_assurance_test.php checks against the tree. A directory without an entry stops the SBOM.
$sources = json_decode((string)@file_get_contents($root . '/assets/vendor/SOURCES.json'), true);
if (!is_array($sources['libraries'] ?? null)) {
    fwrite(STDERR, "sbom: assets/vendor/SOURCES.json missing or unreadable\n");
    exit(2);
}
foreach (glob($root . '/assets/vendor/*', GLOB_ONLYDIR) ?: [] as $dir) {
    $s = $sources['libraries'][basename($dir)] ?? null;
    if (!preg_match('/^([a-z]+)-(\d[\w.]*)$/', basename($dir), $m) || !is_array($s)) {
        fwrite(STDERR, "sbom: assets/vendor/" . basename($dir) . " has no entry in assets/vendor/SOURCES.json\n");
        exit(2);
    }
    [$all, $name, $v] = $m;
    $c = ['type' => 'library', 'bom-ref' => "vendored:{$name}@{$v}", 'name' => $name, 'version' => $v, 'scope' => 'required',
          'description' => 'Vendored in assets/vendor/' . basename($dir) . ' (served to browsers; no CDN); upstream ' . $s['name'] . ' ' . $s['version'],
          'purl' => $s['purl'],
          'licenses' => str_contains($s['license'], ' ') ? [['expression' => $s['license']]] : [['license' => ['id' => $s['license']]]],
          'externalReferences' => [['type' => 'distribution', 'url' => $s['source']]]];
    if (isset($s['source_integrity']) && preg_match('/^sha512-(.+)$/', $s['source_integrity'], $im)) {
        $c['hashes'] = [['alg' => 'SHA-512', 'content' => bin2hex(base64_decode($im[1]))]];
    } elseif (isset($s['source_sha256'])) {
        $c['hashes'] = [['alg' => 'SHA-256', 'content' => $s['source_sha256']]];
    }
    $components[] = $c;
}

$pin = json_decode((string)@file_get_contents($root . '/lib/agit8or-connect/PIN.json'), true);
if (is_array($pin)) {
    $components[] = ['type' => 'library', 'bom-ref' => 'vendored:agit8or-connect@' . $pin['commit'], 'name' => 'agit8or-connect',
        'version' => (string)$pin['commit'], 'scope' => 'required', 'purl' => 'pkg:github/agit8or1/agit8or-connect@' . $pin['commit'],
        'description' => 'PHP SDK and application catalog ' . ($pin['catalog_version'] ?? '?') . ', vendored in lib/agit8or-connect',
        'externalReferences' => [['type' => 'vcs', 'url' => (string)$pin['upstream']]]];
    // The licence is read from the vendored LICENSE file (pinned in PIN.json), never assumed.
    $licText = (string)@file_get_contents($root . '/lib/agit8or-connect/LICENSE');
    if (str_starts_with(ltrim($licText), 'MIT License')) {
        $components[count($components) - 1]['licenses'] = [['license' => ['id' => 'MIT']]];
    }
}

$npm = json_decode((string)@file_get_contents($root . '/package-lock.json'), true);
foreach (($npm['packages'] ?? []) as $path => $p) {
    if ($path === '' || !isset($p['version'])) { continue; }
    $name = $p['name'] ?? preg_replace('#^.*node_modules/#', '', $path);
    $purlName = str_starts_with($name, '@') ? '%40' . substr($name, 1) : $name;
    $c = ['type' => 'library', 'bom-ref' => "pkg:npm/{$purlName}@{$p['version']}", 'name' => $name, 'version' => $p['version'],
          'scope' => 'excluded', 'purl' => "pkg:npm/{$purlName}@{$p['version']}", 'description' => 'Development tool dependency (not deployed)'];
    if (!empty($p['license']) && is_string($p['license'])) {
        $c['licenses'] = preg_match('/[ ()]/', $p['license']) ? [['expression' => $p['license']]] : [['license' => ['id' => $p['license']]]];
    }
    if (!empty($p['integrity']) && preg_match('/^sha512-(.+)$/', $p['integrity'], $im)) {
        $c['hashes'] = [['alg' => 'SHA-512', 'content' => bin2hex(base64_decode($im[1]))]];
    }
    $components[$c['bom-ref']] = $c;
}
$components = array_values($components);

$bom = [
    'bomFormat' => 'CycloneDX', 'specVersion' => '1.5', 'version' => 1,
    'serialNumber' => 'urn:uuid:' . vsprintf('%s%s-%s-%s-%s-%s%s%s', str_split(bin2hex(random_bytes(16)), 4)),
    'metadata' => [
        'timestamp' => gmdate('Y-m-d\TH:i:s\Z'),
        'tools' => ['components' => [['type' => 'application', 'name' => 'opnmanager-sbom', 'version' => $version]]],
        'component' => ['type' => 'application', 'bom-ref' => 'opnmanager@' . $version, 'name' => 'OPNManager', 'version' => $version,
                        'licenses' => [['license' => ['id' => 'MIT']]]],
    ],
    'components' => $components,
];
file_put_contents($out, json_encode($bom, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES) . "\n");
$req = count(array_filter($components, fn($c) => $c['scope'] === 'required'));
printf("SBOM: %d components (%d shipped, %d development only) -> %s\n", count($components), $req, count($components) - $req, $out);
