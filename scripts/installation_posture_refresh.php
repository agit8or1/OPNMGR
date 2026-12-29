#!/usr/bin/env php
<?php
/**
 * Refresh the cached installation posture (Security Center > Installation, docs/SECURITY_CENTER.md).
 *
 *   php scripts/installation_posture_refresh.php          recompute and store the cache row (installation_posture_cache)
 *   php scripts/installation_posture_refresh.php --json   also print the export document (no secrets; masked names)
 *
 * Read-only: it reads settings, files and tables and writes only the one cache row. It changes nothing on the host or
 * any firewall and makes no network connection. PHP web settings (display_errors, expose_php, session cookie flags)
 * cannot be measured from the command line and are reported as unknown until "Recheck now" runs in a web request.
 * Optional: it is not scheduled by default; the page computes on demand with a short cache.
 */

if (PHP_SAPI !== 'cli') {
    http_response_code(404);
    exit;
}

require_once dirname(__DIR__) . '/inc/bootstrap.php';
require_once dirname(__DIR__) . '/inc/security/installation_posture.php';

$r = installation_posture_result(true);
$exceptions = installation_posture_exceptions();
if (in_array('--json', $argv, true)) {
    echo json_encode(installation_posture_export($r, $exceptions), JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES), "\n";
    exit(0);
}
$s = installation_posture_summary(installation_posture_apply_exceptions($r['checks'], $exceptions));
printf("Installation posture %s: %d checks, %d fail, %d warn, %d unknown, %d accepted, %d pass, %d not applicable\n",
    $r['generated_at'], $s['total'], $s['fail'], $s['warn'], $s['unknown'], $s['accepted'], $s['pass'], $s['not_applicable']);
exit(0);
