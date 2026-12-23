#!/usr/bin/env php
<?php
/**
 * PHP security check (roadmap security.php_runtime): the one entry point the installer, the remediation wrapper, the
 * in-app updater, scripts/deploy.sh, the daily job and administrators use.
 *
 *   php scripts/php_security_check.php                 human-readable report; stores the result (needs the database)
 *   php scripts/php_security_check.php --json          the structured result as JSON
 *   php scripts/php_security_check.php --no-store      evaluate only: no database (installer, preflight before deploy)
 *   php scripts/php_security_check.php --baseline FILE evaluate against another baseline (an update's), implies --no-store
 *   php scripts/php_security_check.php --branch 8.3    examine that PHP branch's packages
 *   php scripts/php_security_check.php --refresh       also refresh php.net release data (network; stored)
 *   php scripts/php_security_check.php --cron          the daily job: --refresh, store, record the run
 *
 * Exit status: 0 green (verified and patched), 1 yellow (attention), 2 red (vulnerable or unsupported),
 * 3 gray (unable to verify), 4 the check itself failed (with --cron: 0 or 4; the verdict is recorded). Read-only on the host: it never installs or restarts anything
 * (deploy/opnmgr-php-remediate does, as root).
 */

if (PHP_SAPI !== 'cli') {
    http_response_code(404);
    exit;
}

$opts = getopt('', ['json', 'no-store', 'baseline:', 'branch:', 'refresh', 'cron', 'quiet', 'help']);
if (isset($opts['help'])) {
    echo preg_replace('/^ \* ?/m', '', substr((string)file_get_contents(__FILE__), strpos((string)file_get_contents(__FILE__), '/**') + 4, 1400)), "\n";
    exit(0);
}
$store = !isset($opts['no-store']) && !isset($opts['baseline']);
$branch = (string)($opts['branch'] ?? '');
if ($branch !== '' && !preg_match('/^\d+\.\d+$/', $branch)) {
    fwrite(STDERR, "invalid --branch\n");
    exit(4);
}
$baselineFile = isset($opts['baseline']) ? (string)$opts['baseline'] : null;
if ($baselineFile !== null && (!is_file($baselineFile) || !str_ends_with($baselineFile, '.json'))) {
    fwrite(STDERR, "--baseline must name a .json file\n");
    exit(4);
}

require_once __DIR__ . '/../inc/php_security/store.php';
require_once __DIR__ . '/../inc/cron_runs.php';   // cron_run_exit(): plain exit() before cron_run_begin()
if ($store) {
    require_once __DIR__ . '/../inc/bootstrap_agent.php';
    require_once __DIR__ . '/../inc/audit.php';
    if (isset($opts['cron'])) {
        cron_run_begin('php_security_check');
    }
}

try {
    $refresh = null;
    if ($store && (isset($opts['refresh']) || isset($opts['cron']))) {
        // The installed branch only: one request, ten seconds at most.
        $hostBranch = $branch !== '' ? $branch : phpsec_pick_branch(phpsec_dpkg_php_packages('phpsec_default_runner'), PHP_VERSION);
        $refresh = phpsec_refresh_advisories(phpsec_baseline($baselineFile), null, null, [$hostBranch]);
    }
    // OPNMGR_INSTALL_SANDBOX (tests of scripts/install.sh and deploy/opnmgr-php-remediate): host paths under that directory.
    $opt = array_filter(['branch' => $branch, 'baseline_file' => $baselineFile, 'root' => (string)getenv('OPNMGR_INSTALL_SANDBOX')]);
    if ((string)getenv('OPNMGR_INSTALL_SANDBOX') !== '' && (string)getenv('OPNMGR_PHPSEC_MODULES') !== '') {
        $opt['cli_modules'] = explode(',', (string)getenv('OPNMGR_PHPSEC_MODULES'));   // tests: the modules of the simulated PHP
    }
    $r = phpsec_run($opt, $store, isset($opts['cron']) ? 'daily' : 'cli');
} catch (Throwable $e) {
    fwrite(STDERR, 'PHP security check failed: ' . $e->getMessage() . "\n");
    cron_run_exit(4, 'check failed');
}
if ($refresh !== null && $refresh['failed']) {
    $r['notes'][] = 'php.net release data could not be refreshed for ' . implode(', ', $refresh['failed']) . '; the last-known-good copy is used';
}

if (isset($opts['json'])) {
    echo json_encode($r, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES), "\n";
} elseif (!isset($opts['quiet'])) {
    echo 'PHP security: ' . strtoupper($r['status']) . ' - ' . $r['summary'] . "\n";
    foreach ($r['checks'] as $c) {
        printf("  [%-6s] %s%s\n", $c['status'], $c['title'], $c['detail'] !== '' && $c['status'] !== 'green' ? "\n           " . $c['detail'] : '');
    }
    foreach ($r['notes'] ?? [] as $n) { echo "  note: {$n}\n"; }
    if ($r['remediation']['needed']) {
        echo "\nRemediate: {$r['remediation']['command']}\n  or by hand: {$r['remediation']['manual']}\n";
    }
}
if (isset($opts['cron'])) {
    cron_run_finish('php_security_check', true, $r['status'] . ': ' . mb_substr($r['summary'], 0, 150));
}
// From cron the job succeeded when the check ran: the verdict is in the recorded message, the audit log and the
// notification. A non-zero code would record a yellow host as a failed job.
cron_run_exit(isset($opts['cron']) ? 0 : (['green' => 0, 'yellow' => 1, 'red' => 2, 'gray' => 3][$r['status']] ?? 4));
