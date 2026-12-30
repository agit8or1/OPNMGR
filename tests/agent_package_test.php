<?php
/**
 * The agent's version label must have exactly one source.
 *
 * agent.sh and checkin.sh each carried their own AGENT_VERSION literal, and they
 * drifted: agent.sh said 1.6.2 while checkin.sh said 1.1.7. checkin.sh is what
 * the `checkin` configctl action runs - the GUI's force-check-in button and
 * `configctl opnmanager_agent checkin` both invoke it - and the manager records
 * whatever version the payload reports. So one button press relabelled a current
 * agent as eight releases old, dropping it below the minimum supported version,
 * costing nine points of health score and flagging it as needing an update,
 * until the next scheduled check-in put the real version back.
 *
 * Only agent.sh declares the version now. Everything else reads it from there,
 * and this suite fails if a second literal reappears.
 */

$passed = 0;
$failed = 0;

function check(string $what, bool $ok, string $detail = ''): void
{
    global $passed, $failed;
    if ($ok) {
        $passed++;
        return;
    }
    $failed++;
    echo "FAIL: {$what}\n";
    if ($detail !== '') {
        echo "      {$detail}\n";
    }
}

$root      = dirname(__DIR__);
$agentDir  = $root . '/plugin/os-opnmanager-agent/src/opnsense/scripts/OPNsense/OPNManagerAgent';
$agentFile = $agentDir . '/agent.sh';

check('the agent source tree is present', is_dir($agentDir), $agentDir);
check('agent.sh is present', is_file($agentFile));

// ---------------------------------------------------------------------------
// 1. agent.sh declares the version, and it matches the release.
// ---------------------------------------------------------------------------

$agent = is_file($agentFile) ? (string) file_get_contents($agentFile) : '';
$declared = '';
if (preg_match('/^AGENT_VERSION="([^"]+)"/m', $agent, $m)) {
    $declared = $m[1];
}
check('agent.sh declares AGENT_VERSION', $declared !== '');

require_once $root . '/inc/version.php';
check('agent.sh matches AGENT_VERSION in inc/version.php',
    $declared === AGENT_VERSION,
    'agent.sh = ' . var_export($declared, true) . ', inc/version.php = ' . AGENT_VERSION);

// ---------------------------------------------------------------------------
// 2. No other agent script carries its own literal.
// ---------------------------------------------------------------------------

$scripts = is_dir($agentDir) ? (glob($agentDir . '/*.sh') ?: []) : [];
check('there are agent scripts to examine', count($scripts) >= 2, 'found ' . count($scripts));

$offenders = [];
foreach ($scripts as $script) {
    if (realpath($script) === realpath($agentFile)) {
        continue; // agent.sh is the single source
    }
    $body = (string) file_get_contents($script);
    // A literal assignment, as opposed to reading it out of agent.sh.
    if (preg_match('/^AGENT_VERSION=["\']?[0-9]+\.[0-9]+/m', $body)) {
        $offenders[] = basename($script);
    }
}
check('no other agent script hardcodes a version', $offenders === [],
    'hardcoded in: ' . implode(', ', $offenders));

// The guard must not be vacuous: prove the pattern matches a literal when one
// is actually present.
check('the literal pattern works',
    preg_match('/^AGENT_VERSION=["\']?[0-9]+\.[0-9]+/m', "#!/bin/sh\nAGENT_VERSION=\"1.1.7\"\n") === 1);

// ---------------------------------------------------------------------------
// 3. Scripts that need the version read it from agent.sh.
// ---------------------------------------------------------------------------

$checkin = $agentDir . '/checkin.sh';
if (is_file($checkin)) {
    $body = (string) file_get_contents($checkin);
    check('checkin.sh derives the version from agent.sh',
        strpos($body, "grep '^AGENT_VERSION='") !== false);
    check('checkin.sh fails loudly if it cannot read the version',
        preg_match('/if \[ -z "\$AGENT_VERSION" \]/', $body) === 1);
    check('checkin.sh still reports a version in its payload',
        strpos($body, 'agent_version') !== false);
}

// ---------------------------------------------------------------------------
// 4. A published agent version never changes contents.
//
// 3.150.0 added a collector to both agents without a version bump, so its
// release would have attached a signed 1.9.9 and 1.0.8 that differ from the
// packages firewalls already run. tests/fixtures/agent_published_digests.json
// holds the content digest of each published version; add a line when a new
// version is published, never edit one.
// ---------------------------------------------------------------------------

require_once $root . '/inc/agent_package.php';
require_once $root . '/inc/pfsense_agent_package.php';

/** Whether $version may be built with these contents: identical to what was published, or newer than all of it. */
function published_contents_ok(array $published, string $version, ?string $digest): bool
{
    if ($digest === null || $published === []) {
        return false;
    }
    if (isset($published[$version])) {
        return hash_equals((string) $published[$version], $digest);
    }
    foreach (array_keys($published) as $v) {
        if (version_compare($version, (string) $v, '<=')) {
            return false;
        }
    }
    return true;
}

check('the published-contents rule accepts the same contents and a newer version, and refuses changed contents, an older version and a failed build',
    published_contents_ok(['1.9.9' => 'aa'], '1.9.9', 'aa') && published_contents_ok(['1.9.9' => 'aa'], '1.9.10', 'bb')
    && !published_contents_ok(['1.9.9' => 'aa'], '1.9.9', 'bb') && !published_contents_ok(['1.9.9' => 'aa'], '1.9.8', 'bb')
    && !published_contents_ok(['1.9.9' => 'aa'], '1.9.9', null) && !published_contents_ok([], '1.9.9', 'aa'));

$published = json_decode((string) file_get_contents(__DIR__ . '/fixtures/agent_published_digests.json'), true);
$out = sys_get_temp_dir() . '/opnmgr-agent-pkg-' . bin2hex(random_bytes(6));
mkdir($out, 0700);
$builds = [
    'opnsense' => ['build_agent_package.sh', AGENT_VERSION, agent_package_name(AGENT_VERSION), 'agent_package_content_digest'],
    'pfsense'  => ['build_pfsense_agent_package.sh', PFSENSE_AGENT_VERSION, pfsense_package_name(PFSENSE_AGENT_VERSION), 'pfsense_package_content_digest'],
];
foreach ($builds as $platform => [$script, $version, $name, $digestOf]) {
    $log = [];
    exec('OUT_DIR=' . escapeshellarg($out) . ' sh ' . escapeshellarg("{$root}/scripts/{$script}") . ' 2>&1', $log, $rc);
    $digest = $rc === 0 ? $digestOf("{$out}/{$name}") : null;
    check("the {$platform} agent source still builds the published {$version}, or carries a new version",
        published_contents_ok((array) ($published[$platform] ?? []), $version, $digest),
        'built ' . var_export($digest, true) . ($rc === 0 ? ': bump the agent version instead of changing a published one' : ': ' . implode(' | ', $log)));
}
foreach (glob($out . '/*') ?: [] as $f) {
    unlink($f);
}
rmdir($out);

echo "\n{$passed} passed, {$failed} failed\n";
exit($failed === 0 ? 0 : 1);
