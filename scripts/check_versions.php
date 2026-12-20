<?php
/**
 * Version consistency check.
 *
 * The VERSION file is the single authoritative source for the application
 * version. For the agent, the authority is the newest RELEASED tarball in
 * downloads/plugins/ - not the in-source agent.sh - because that is the only
 * version a firewall can actually be upgraded to. A source bump that was never
 * packaged is drift, not a release: it makes the UI offer an agent update that
 * cannot be downloaded. Everything else - README badge, inc/version.php
 * constants, the installer's PLUGIN_VERSION, the release manifest, CHANGELOG
 * heading - must agree with those rather than being maintained by hand.
 *
 * Usage:
 *   php scripts/check_versions.php          # report, exit 1 on drift
 *   php scripts/check_versions.php --fix    # rewrite derived references
 *
 * Runs in CI so drift fails the build rather than being noticed months later.
 *
 * @since 3.17.0
 */

if (PHP_SAPI !== 'cli') {
    http_response_code(403);
    exit("check_versions.php may only be run from the command line\n");
}

$root = dirname(__DIR__);
$fix  = in_array('--fix', $argv, true);

// --- authoritative sources --------------------------------------------------
$appVersion = trim((string)@file_get_contents($root . '/VERSION'));
if ($appVersion === '') {
    fwrite(STDERR, "VERSION file is missing or empty\n");
    exit(1);
}

// Newest agent tarball that has actually been published for download.
$agentVersion = '';
foreach (glob($root . '/downloads/plugins/os-opnmanager-agent-*.tar.gz') ?: [] as $tarball) {
    if (preg_match('/-(\d+\.\d+\.\d+)\.tar\.gz$/', basename($tarball), $m)
        && ($agentVersion === '' || version_compare($m[1], $agentVersion, '>'))) {
        $agentVersion = $m[1];
    }
}

// The in-source agent script, for the unreleased-bump check below.
$agentScript = $root . '/plugin/os-opnmanager-agent/src/opnsense/scripts/OPNsense/OPNManagerAgent/agent.sh';
$agentSourceVersion = '';
if (is_file($agentScript)
    && preg_match('/^AGENT_VERSION="([^"]+)"/m', (string)file_get_contents($agentScript), $m)) {
    $agentSourceVersion = $m[1];
}

// `downloads/` is gitignored, so a fresh checkout (CI, a clone) has no release
// artifacts to read. That is not drift: fall back to the AGENT_VERSION constant,
// which IS tracked, and skip the checks that only a real release can answer.
$haveReleases = $agentVersion !== '';
if (!$haveReleases) {
    $versionFile = (string)@file_get_contents($root . '/inc/version.php');
    if (preg_match("/define\('AGENT_VERSION',\s*'([^']+)'\)/", $versionFile, $m)) {
        $agentVersion = $m[1];
    }
}

if ($agentVersion === '') {
    fwrite(STDERR, "No released agent tarball in downloads/plugins/ and no "
                 . "AGENT_VERSION constant in inc/version.php to fall back to\n");
    exit(1);
}

printf("Authoritative: application %s, agent %s (%s)\n",
       $appVersion, $agentVersion,
       $haveReleases ? 'newest released tarball' : 'AGENT_VERSION constant');
if (!$haveReleases) {
    echo "No release artifacts in this checkout (downloads/ is gitignored);\n";
    echo "release-only checks are skipped.\n";
}
echo "\n";

$problems = [];
$fixed    = [];

/**
 * Check one derived reference, optionally rewriting it.
 */
function check_reference(string $file, string $pattern, string $expected, string $label,
               callable $replace, bool $fix, array &$problems, array &$fixed): void {
    if (!is_file($file)) {
        return;
    }
    $content = (string)file_get_contents($file);

    if (!preg_match($pattern, $content, $m)) {
        $problems[] = sprintf('%s: could not find %s', basename($file), $label);
        return;
    }

    if ($m[1] === $expected) {
        printf("  ok       %-22s %s = %s\n", basename($file), $label, $m[1]);
        return;
    }

    if ($fix) {
        $updated = $replace($content);
        if ($updated !== $content) {
            file_put_contents($file, $updated);
            $fixed[] = sprintf('%s: %s %s -> %s', basename($file), $label, $m[1], $expected);
            printf("  FIXED    %-22s %s %s -> %s\n", basename($file), $label, $m[1], $expected);
            return;
        }
    }

    $problems[] = sprintf('%s: %s is %s, expected %s', basename($file), $label, $m[1], $expected);
    printf("  DRIFT    %-22s %s = %s (expected %s)\n", basename($file), $label, $m[1], $expected);
}

// --- README badge -----------------------------------------------------------
check_reference(
    $root . '/README.md',
    '/badge\/version-([0-9][^-]*)-blue/',
    $appVersion,
    'version badge',
    fn(string $c) => preg_replace('/(badge\/version-)[0-9][^-]*(-blue)/', '${1}' . $appVersion . '${2}', $c)
                   ?: $c,
    $fix, $problems, $fixed
);

check_reference(
    $root . '/README.md',
    '/\*\*Agent\*\*: v([0-9][0-9.]*)/',
    $agentVersion,
    'agent version',
    fn(string $c) => preg_replace('/(\*\*Agent\*\*: v)[0-9][0-9.]*/', '${1}' . $agentVersion, $c) ?: $c,
    $fix, $problems, $fixed
);

check_reference(
    $root . '/README.md',
    '/\[!\[v([0-9][0-9.]*)\]/',
    $appVersion,
    'version link text',
    fn(string $c) => preg_replace('/(\[!\[v)[0-9][0-9.]*(\])/', '${1}' . $appVersion . '${2}', $c) ?: $c,
    $fix, $problems, $fixed
);

// The compatibility table and the sentence directly under it both name the
// application version. Neither was covered, while that same sentence claimed
// "CI enforces these ... so no reference in the tree can drift out of step" -
// so the one paragraph asserting the guarantee was the paragraph drifting. Both
// sat at 3.29.0 through two releases.
check_reference(
    $root . '/README.md',
    '/\| Application \| ([0-9][0-9.]*) \|/',
    $appVersion,
    'compatibility table',
    fn(string $c) => preg_replace('/(\| Application \| )[0-9][0-9.]*( \|)/', '${1}' . $appVersion . '${2}', $c) ?: $c,
    $fix, $problems, $fixed
);

// The Agent row of that same table was uncovered too, and drifted three agent
// releases behind (1.6.2 while 1.6.5 was published) - the exact failure the
// comment above describes, one row lower.
check_reference(
    $root . '/README.md',
    '/\| Agent \| v([0-9][0-9.]*) \|/',
    $agentVersion,
    'compatibility table agent',
    fn(string $c) => preg_replace('/(\| Agent \| v)[0-9][0-9.]*( \|)/', '${1}' . $agentVersion . '${2}', $c) ?: $c,
    $fix, $problems, $fixed
);

check_reference(
    $root . '/README.md',
    '/enforces these against `VERSION` and the published artifact \x{2014} application ([0-9][0-9.]*),/u',
    $appVersion,
    'enforcement sentence',
    fn(string $c) => preg_replace('/(enforces these against `VERSION` and the published artifact \x{2014} application )[0-9][0-9.]*(,)/u', '${1}' . $appVersion . '${2}', $c) ?: $c,
    $fix, $problems, $fixed
);

// --- inc/version.php --------------------------------------------------------
// APP_VERSION already reads the VERSION file. AGENT_VERSION is the single
// constant for the newest installable agent (LATEST_AGENT_VERSION in
// inc/agent_version.php is just an alias of it) and must match the release.
check_reference(
    $root . '/inc/version.php',
    "/define\('AGENT_VERSION',\s*'([^']+)'\)/",
    $agentVersion,
    'AGENT_VERSION',
    fn(string $c) => preg_replace("/(define\('AGENT_VERSION',\s*')[^']+('\))/", '${1}' . $agentVersion . '${2}', $c) ?: $c,
    $fix, $problems, $fixed
);

// --- installer + release manifest -------------------------------------------
check_reference(
    $root . '/downloads/plugins/install_opnmanager_agent.sh',
    '/^PLUGIN_VERSION="([^"]+)"/m',
    $agentVersion,
    'PLUGIN_VERSION',
    fn(string $c) => preg_replace('/(^PLUGIN_VERSION=")[^"]+(")/m', '${1}' . $agentVersion . '${2}', $c) ?: $c,
    $fix, $problems, $fixed
);

check_reference(
    $root . '/downloads/AGENT_VERSION.txt',
    '/^\s*(\S+)\s*$/',
    $agentVersion,
    'published agent version',
    fn(string $c) => $agentVersion . "\n",
    $fix, $problems, $fixed
);

// --- pfSense agent ------------------------------------------------------------
// A separate package with its own version line: PFSENSE_AGENT_VERSION in
// inc/version.php is the authority (the build refuses a tree that disagrees with
// it). The README compatibility table said v1.0.0 while the code was at 1.0.2,
// because nothing checked it; now every reference is.
$pfsenseVersion = '';
if (preg_match("/define\('PFSENSE_AGENT_VERSION',\s*'([^']+)'\)/", (string)@file_get_contents($root . '/inc/version.php'), $m)) {
    $pfsenseVersion = $m[1];
}
if ($pfsenseVersion === '') {
    $problems[] = 'inc/version.php: could not find PFSENSE_AGENT_VERSION';
} else {
    // [file, pattern, label, rewritable]. Checked here rather than through check() so that a
    // missing file is drift too: the installer and the agent must exist, not merely agree.
    $pfRefs = [
        ['/agent/pfsense/opnmgr_agent.sh', '/^(AGENT_VERSION=")([^"]+)(")/m', 'pfSense AGENT_VERSION', false],
        ['/downloads/pfsense/install_opnmgr_agent_pfsense.sh', '/^(AGENT_PKG_VERSION=")([^"]+)(")/m', 'pfSense AGENT_PKG_VERSION', true],
        ['/README.md', '/(\| pfSense agent \| v)([0-9][0-9.]*)( \|)/', 'compatibility table pfSense agent', true],
        ['/docs/PLATFORMS.md', '/^(### pfSense: `agent\/pfsense\/` \()([0-9][0-9.]*)(\))/m', 'pfSense agent heading', true],
    ];
    foreach ($pfRefs as [$rel, $pattern, $label, $rewritable]) {
        $file = $root . $rel;
        $content = is_file($file) ? (string)file_get_contents($file) : null;
        if ($content === null || !preg_match($pattern, $content, $m)) {
            $problems[] = sprintf('%s: could not find %s', ltrim($rel, '/'), $label);
            continue;
        }
        if ($m[2] === $pfsenseVersion) {
            printf("  ok       %-22s %s = %s\n", basename($file), $label, $m[2]);
            continue;
        }
        if ($fix && $rewritable) {
            // The agent's own label is never rewritten: it is bumped with its code.
            file_put_contents($file, (string)preg_replace($pattern, '${1}' . $pfsenseVersion . '${3}', $content, 1));
            $fixed[] = sprintf('%s: %s %s -> %s', basename($file), $label, $m[2], $pfsenseVersion);
            printf("  FIXED    %-22s %s %s -> %s\n", basename($file), $label, $m[2], $pfsenseVersion);
            continue;
        }
        $problems[] = sprintf('%s: %s is %s, expected %s', basename($file), $label, $m[2], $pfsenseVersion);
        printf("  DRIFT    %-22s %s = %s (expected %s)\n", basename($file), $label, $m[2], $pfsenseVersion);
    }
}

// --- source vs published tarball --------------------------------------------
// Warning only, never drift: the plugin source legitimately runs ahead of the
// last package between releases. It exists because agent.sh carries the version
// label by hand, so source can sit at a version already published with different
// contents - and the next packaging run would then overwrite a released tarball.
// Whoever cuts that release must bump AGENT_VERSION first.
if ($haveReleases && $agentSourceVersion !== '' && $agentSourceVersion === $agentVersion) {
    $tarball = $root . '/downloads/plugins/os-opnmanager-agent-' . $agentVersion . '.tar.gz';
    $sourceDir = $root . '/plugin/os-opnmanager-agent/src';
    if (is_file($tarball) && is_dir($sourceDir)) {
        $prefix = 'phar://' . realpath($tarball) . '/';
        $packaged = [];
        try {
            $phar = new PharData($tarball);
            foreach (new RecursiveIteratorIterator($phar) as $entry) {
                if (!$entry->isFile()) continue;
                $rel = substr($entry->getPathname(), strlen($prefix));
                $packaged[$rel] = md5_file($entry->getPathname());
            }
        } catch (Throwable $e) {
            $packaged = [];
        }

        if ($packaged) {
            $differs = [];
            $rii = new RecursiveIteratorIterator(
                new RecursiveDirectoryIterator($sourceDir, FilesystemIterator::SKIP_DOTS)
            );
            foreach ($rii as $file) {
                if (!$file->isFile()) continue;
                $rel = substr($file->getPathname(), strlen($sourceDir) + 1);
                if (strpos($rel, '__pycache__') !== false) continue;
                if (!isset($packaged[$rel])) {
                    $differs[] = $rel . ' (not packaged)';
                } elseif ($packaged[$rel] !== md5_file($file->getPathname())) {
                    $differs[] = $rel . ' (modified)';
                }
            }
            if ($differs) {
                sort($differs);
                printf("  WARNING  %-22s source differs from the published v%s tarball:\n",
                       'plugin/src', $agentVersion);
                foreach ($differs as $d) {
                    printf("           %s\n", $d);
                }
                printf("           Bump AGENT_VERSION before packaging - do not republish v%s.\n",
                       $agentVersion);
            }
        }
    }
}

// --- unreleased source bump -------------------------------------------------
// Never auto-fixed in either direction: the answer is either to package the new
// agent or to revert the bump, and only a human knows which.
if ($haveReleases && $agentSourceVersion !== ''
    && version_compare($agentSourceVersion, $agentVersion, '>')) {
    $problems[] = sprintf(
        'agent.sh: source is v%s but the newest released tarball is v%s - either package v%s or revert the bump',
        $agentSourceVersion, $agentVersion, $agentSourceVersion
    );
    printf("  UNRELEASED agent.sh              AGENT_VERSION = %s (newest release %s)\n",
           $agentSourceVersion, $agentVersion);
} elseif ($agentSourceVersion !== '') {
    printf("  ok       %-22s %s = %s\n", 'agent.sh', 'AGENT_VERSION', $agentSourceVersion);
}

// --- CHANGELOG --------------------------------------------------------------
check_reference(
    $root . '/CHANGELOG.md',
    '/^## Version ([0-9][0-9.]*)/m',
    $appVersion,
    'newest entry',
    fn(string $c) => $c,   // never rewritten: a missing entry is a real omission
    false, $problems, $fixed
);

// --- In-app changelog -------------------------------------------------------
// about.php renders getChangelogEntries(), so this is what an operator sees as
// "what's new" on their own installation. It drifted seven releases behind
// VERSION before this check existed, and the 3.21 line went missing before
// that, so the file-based CHANGELOG check alone was demonstrably not enough.
check_reference(
    $root . '/inc/changelog.json',   // the history moved out of inc/version.php in 3.137.0
    '/"version":\s*"([0-9][0-9.]*)"/',
    $appVersion,
    'in-app changelog newest entry',
    fn(string $c) => $c,   // never rewritten: a missing entry is a real omission
    false, $problems, $fixed
);

// ---------------------------------------------------------------------------
echo "\n";

if ($fixed) {
    printf("%d reference(s) updated.\n", count($fixed));
}

if ($problems) {
    echo "Version drift:\n";
    foreach ($problems as $p) {
        echo "  - {$p}\n";
    }
    echo "\nRun with --fix to rewrite the derived references.\n";
    echo "A missing CHANGELOG entry is never auto-fixed: write it.\n";
    exit(1);
}

echo "All version references agree.\n";
exit(0);
