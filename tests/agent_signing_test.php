<?php
/**
 * A signing policy the fleet cannot satisfy must be visible, not silent.
 *
 * The server side of agent request signing is complete - HMAC-SHA256
 * verification, a freshness window, nonce replay rejection, a per-firewall
 * ratchet, three fleet-wide modes - and the check-in response hands the agent
 * its signing secret along with the canonical string to sign, annotated "Sign
 * requests once supported."
 *
 * No agent release has ever contained a line of signing code. The agent does
 * not store the api_secret it is sent, computes no HMAC, and sends no
 * X-OPNMGR-Signature header. agent_signing_supported is therefore 0 for every
 * firewall.
 *
 * That makes agent_auth_mode = require_signed a trap: it reads as the hardened
 * option, refuses every check-in in the fleet, and has no UI - so it can only
 * be set by someone who went looking in the database, which is exactly the
 * person likely to choose it.
 *
 * The policy is reported, never overridden. Silently downgrading a security
 * setting is the failure this codebase has been full of; the interface keeps
 * working when agents are refused, so a loud banner is the route back.
 */

$passed = 0;
$failed = 0;

function check(string $what, bool $ok, string $detail = ''): void
{
    global $passed, $failed;
    if ($ok) { $passed++; return; }
    $failed++;
    echo "FAIL: {$what}\n";
    if ($detail !== '') { echo "      {$detail}\n"; }
}

$root = dirname(__DIR__);
$src  = (string) @file_get_contents($root . '/inc/agent_signing_status.php');
check('inc/agent_signing_status.php exists', $src !== '');

// ---------------------------------------------------------------------------
// 1. The agent genuinely cannot sign - the premise of all of this.
// ---------------------------------------------------------------------------

$agentDir = $root . '/plugin/os-opnmanager-agent/src/opnsense/scripts/OPNsense/OPNManagerAgent';
$agentSrc = '';
foreach (glob($agentDir . '/*.sh') ?: [] as $f) {
    $agentSrc .= (string) file_get_contents($f);
}
check('the agent source was found', $agentSrc !== '');

// This assertion used to read "no released agent computes a signature", and it
// failed the moment 1.6.4 was built - which is what it was for. The premise has
// changed, so the assertion changed with it rather than being deleted: the agent
// must now sign, and the banner's wording had to be corrected at the same time.
check('the agent computes a signature',
    preg_match('/X-OPNMGR-Signature/i', $agentSrc) === 1
    // 1.9.2: HMAC with the key read from its file, not argv. 1.9.8: the same Python process also hashes the body
    // (read from stdin) and makes the nonce and time stamp, so the HMAC is over the canonical string it built.
    && preg_match('/k\s*=\s*open\(sys\.argv\[1\],\s*"rb"\)\.read\(\)\.strip\(\)/', $agentSrc) === 1
    && preg_match('/hmac\.new\(k,\s*(sys\.stdin\.buffer\.read\(\)|canonical\.encode\(\)),\s*hashlib\.sha256\)/', $agentSrc) === 1,
    'signing landed in agent 1.6.4; if it is removed, agent_signing_status() needs revisiting');

// ---------------------------------------------------------------------------
// 2. The status helper reports rather than overrides.
// ---------------------------------------------------------------------------

check('the policy is not silently downgraded',
    !preg_match("/save_setting\(\s*'agent_auth_mode'/", $src)
    && !preg_match("/UPDATE settings.*agent_auth_mode/i", $src),
    'a security setting that quietly reverts itself is the failure being fixed, not the fix');

check('require_signed with no signing agents is reported unsatisfiable',
    strpos($src, "\$mode !== 'require_signed'") !== false);

check('every other mode is treated as satisfiable',
    preg_match("/satisfiable.*require_signed/s", $src) === 1,
    'compatibility and prefer_signed tolerate an agent that cannot sign');

// ---------------------------------------------------------------------------
// 3. Pure evaluation, exercised directly.
// ---------------------------------------------------------------------------

// Reimplement the decision here so the rule itself is pinned, independent of
// whatever the live database happens to hold.
// Since 3.85.0 require_signed is the default, so the rule counts enrolled
// firewalls that would be refused (never signed, no legacy exemption): an
// empty fleet - every fresh install - is not refused by anything.
$satisfiable = fn(string $mode, int $refused): bool =>
    $mode !== 'require_signed' || $refused === 0;

check('require_signed with non-signing agents is unsatisfiable', !$satisfiable('require_signed', 2));
check('require_signed with one refused agent is unsatisfiable', !$satisfiable('require_signed', 1));
check('require_signed with every agent signing or exempt is satisfiable', $satisfiable('require_signed', 0));
check('compatibility is satisfiable with no signers', $satisfiable('compatibility', 2));
check('prefer_signed is satisfiable with no signers', $satisfiable('prefer_signed', 2));
check('the source applies the same rule', strpos($src, "\$satisfiable = \$mode !== 'require_signed' || \$refused === 0;") !== false);
check('exemptions are counted', strpos($src, 'agent_auth_legacy_until') !== false);

// ---------------------------------------------------------------------------
// 4. The banner says what to do about it.
// ---------------------------------------------------------------------------

check('the banner names the setting', strpos($src, 'agent_auth_mode') !== false);
check('the banner gives the way back',
    strpos($src, 'compatibility') !== false && stripos($src, 'restore check-ins') !== false,
    'a refused fleet cannot fix itself; the operator needs the exact remedy');
check('the banner says which agent version signs',
    strpos($src, '1.6.4') !== false,
    'an operator needs to know what to upgrade to, not just that something is wrong');

$header = (string) @file_get_contents($root . '/inc/header.php');
check('the banner is rendered from the shared header',
    strpos($header, 'agent_signing_banner') !== false);
check('a failing banner cannot take the page down',
    preg_match('/agent_signing_banner.*catch \(Throwable/s', $header) === 1);

echo "\n{$passed} passed, {$failed} failed\n";
exit($failed === 0 ? 0 : 1);
