<?php
/**
 * A server whose PHP is older than OPNManager needs (3.152.0) is refused clearly: the update preflight says so and the
 * migration runner stops before it touches the database. CI runs this on PHP 8.1 (job "PHP compatibility"), where both
 * must still parse and run; on a supported PHP it checks that neither refuses. No database, nothing is written.
 *
 *   php tests/php_minimum_test.php
 */

$root = dirname(__DIR__);
$old = PHP_VERSION_ID < 80300;
$failed = 0;
$check = function (string $what, bool $ok, string $detail = '') use (&$failed): void {
    echo ($ok ? '  PASS  ' : '  FAIL  ') . $what . ($ok || $detail === '' ? '' : "\n        " . substr($detail, 0, 800)) . "\n";
    $failed += $ok ? 0 : 1;
};
$run = function (string $args): array {
    exec(escapeshellarg(PHP_BINARY) . ' ' . $args . ' 2>&1', $out, $rc);
    return [$rc, implode("\n", $out)];
};
echo 'PHP ' . PHP_VERSION . ($old ? " (older than the minimum)\n" : " (supported)\n");

$branch = PHP_MAJOR_VERSION . '.' . PHP_MINOR_VERSION;
[$rc, $out] = $run(escapeshellarg($root . '/scripts/php_security_check.php') . ' --no-store --json --branch ' . $branch);
$r = json_decode($out, true);
$ids = array_column((array)($r['checks'] ?? []), 'id');
$check('the update preflight runs on this PHP and returns its result', is_array($r) && isset($r['status']), $out);
if ($old) {
    $check('it refuses the release (exit 2, the updater stops before activating it)', $rc === 2 && in_array('application_minimum', $ids, true), $out);
    $check('the summary names the PHP that is needed', str_contains((string)($r['summary'] ?? ''), 'needs PHP 8.3 or newer'), $out);
    [$rc, $out] = $run(escapeshellarg($root . '/scripts/migrate.php') . ' --status');
    $check('the migration runner stops before it reads the configuration or the database', $rc === 1
        && str_contains($out, 'needs PHP 8.3 or newer') && str_contains($out, 'Nothing was changed'), $out);
} else {
    $check('it does not refuse a supported PHP for its branch', !in_array('application_minimum', $ids, true), $out);
}
echo "\n" . ($failed === 0 ? 'all passed' : "{$failed} failed") . "\n";
exit($failed === 0 ? 0 : 1);
