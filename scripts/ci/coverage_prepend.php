<?php
/**
 * Line coverage for one PHP process (CI coverage job only; docs/CODE_ASSURANCE.md).
 *
 * scripts/ci/coverage.php points auto_prepend_file here through an extra ini
 * directory in PHP_INI_SCAN_DIR, so every PHP process a suite starts - the
 * suite, the endpoint subprocesses of tests/runner.php, runners and scripts -
 * is measured, not just the suite's own process. Each process writes one JSON
 * file into OPNMGR_COVERAGE_DIR: {"relative/path.php": {"line": 1 | -1}}
 * (1 executed, -1 executable but not executed). Nothing is printed.
 */

if (function_exists('pcov\\start') && is_string(getenv('OPNMGR_COVERAGE_DIR')) && getenv('OPNMGR_COVERAGE_DIR') !== '') {
    \pcov\start();
    register_shutdown_function(function () {
        // Registered during shutdown, so it runs after the shutdown functions the script itself registers.
        register_shutdown_function(function () {
            \pcov\stop();
            $root = dirname(__DIR__, 2) . '/';
            $keep = [];
            foreach (\pcov\collect(\pcov\all) as $file => $lines) {
                if (!str_starts_with($file, $root)) {
                    continue;
                }
                $rel = substr($file, strlen($root));
                if (preg_match('#^(vendor|tests|scripts/ci|node_modules)/#', $rel)) {
                    continue;
                }
                $keep[$rel] = $lines;
            }
            if ($keep) {
                $dir = rtrim((string)getenv('OPNMGR_COVERAGE_DIR'), '/');
                @file_put_contents($dir . '/' . getmypid() . '-' . bin2hex(random_bytes(6)) . '.json', json_encode($keep), LOCK_EX);
            }
        });
    });
}
