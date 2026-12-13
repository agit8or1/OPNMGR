<?php
/**
 * Software bill of materials (3.94.0): CycloneDX 1.5 JSON for OPNManager, written to argument 1 (default sbom.cdx.json).
 *
 * Components, each with version, licence and a package URL where one exists:
 *   - Composer packages from composer.lock                        (scope: required - shipped and loaded at runtime)
 *   - front-end libraries vendored in assets/vendor/<name>-<ver>   (scope: required - served to browsers)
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

$assetLicences = ['bootstrap' => 'MIT', 'chartjs' => 'MIT', 'leaflet' => 'BSD-2-Clause', 'inter' => 'OFL-1.1',
                  'fontawesome' => 'MIT AND OFL-1.1 AND CC-BY-4.0', 'gridstack' => 'MIT', 'markercluster' => 'MIT'];
$assetPurl = ['bootstrap' => 'pkg:npm/bootstrap', 'chartjs' => 'pkg:npm/chart.js', 'leaflet' => 'pkg:npm/leaflet',
              'fontawesome' => 'pkg:npm/%40fortawesome/fontawesome-free', 'inter' => 'pkg:github/rsms/inter',
              'gridstack' => 'pkg:npm/gridstack', 'markercluster' => 'pkg:npm/leaflet.markercluster'];
foreach (glob($root . '/assets/vendor/*', GLOB_ONLYDIR) ?: [] as $dir) {
    if (!preg_match('/^([a-z]+)-(\d[\w.]*)$/', basename($dir), $m)) {
        fwrite(STDERR, "sbom: cannot read name-version from assets/vendor/" . basename($dir) . "\n");
        exit(2);
    }
    [$all, $name, $v] = $m;
    $l = $assetLicences[$name] ?? null;
    $c = ['type' => 'library', 'bom-ref' => "vendored:{$name}@{$v}", 'name' => $name, 'version' => $v, 'scope' => 'required',
          'description' => 'Vendored in assets/vendor/' . basename($dir) . ' (served to browsers; no CDN)'];
    if (isset($assetPurl[$name])) { $c['purl'] = $assetPurl[$name] . '@' . $v; }
    if ($l !== null) { $c['licenses'] = str_contains($l, ' ') ? [['expression' => $l]] : [['license' => ['id' => $l]]]; }
    $components[] = $c;
}

$pin = json_decode((string)@file_get_contents($root . '/lib/agit8or-connect/PIN.json'), true);
if (is_array($pin)) {
    $components[] = ['type' => 'library', 'bom-ref' => 'vendored:agit8or-connect@' . $pin['commit'], 'name' => 'agit8or-connect',
        'version' => (string)$pin['commit'], 'scope' => 'required', 'purl' => 'pkg:github/agit8or1/agit8or-connect@' . $pin['commit'],
        'description' => 'PHP SDK and application catalog ' . ($pin['catalog_version'] ?? '?') . ', vendored in lib/agit8or-connect'];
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
