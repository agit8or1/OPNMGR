<?php
/**
 * Line coverage for one PHP process (CI coverage job only; docs/CODE_ASSURANCE.md).
 *
 * scripts/ci/coverage.php points auto_prepend_file here through an extra ini
 * directory in PHP_INI_SCAN_DIR, so every PHP process a suite starts - the
 * suite, the endpoint subprocesses of tests/runner.php, `php -S` servers (once
 * per request), runners and scripts - is measured, not just the suite's own
 * process. Each process (each request, under `php -S`) writes one JSON record
 * into OPNMGR_COVERAGE_DIR:
 *
 *   {"v":2, "pid":123, "sapi":"cli", "script":"tests/x_test.php",
 *    "lines": {"relative/path.php": {"line": 1 | -1}}}
 *
 * (1 executed, -1 executable but not executed). A record is written even when
 * the process loaded no application file, so the runner can tell "this suite
 * started PHP children and they were measured" from "they were not".
 *
 * OPNMGR_COVERAGE_ALIAS_ROOTS (PATH_SEPARATOR-separated) names copies of this
 * tree (tests/clean_install_enrollment_test.php runs a copy in a temp
 * directory); their files are recorded under the same relative paths.
 *
 * Nothing is printed, and nothing here touches sessions, headers or output
 * buffers: the prepend runs before the script, so anything it emitted would
 * turn the script's session_start()/header() into "headers already sent".
 */

if (function_exists('pcov\\start') && is_string(getenv('OPNMGR_COVERAGE_DIR')) && getenv('OPNMGR_COVERAGE_DIR') !== '') {
    \pcov\start();
    register_shutdown_function(function () {
        // Registered during shutdown, so it runs after the shutdown functions the script itself registers.
        register_shutdown_function(function () {
            \pcov\stop();
            $roots = [dirname(__DIR__, 2) . '/'];
            foreach (explode(PATH_SEPARATOR, (string)getenv('OPNMGR_COVERAGE_ALIAS_ROOTS')) as $alias) {
                if ($alias !== '') {
                    $roots[] = rtrim($alias, '/') . '/';
                    $real = realpath($alias);
                    if ($real !== false) {
                        $roots[] = rtrim($real, '/') . '/';
                    }
                }
            }
            $rel = function (string $file) use ($roots): ?string {
                foreach ($roots as $root) {
                    if (str_starts_with($file, $root)) {
                        return substr($file, strlen($root));
                    }
                }
                return null;
            };
            $keep = [];
            foreach (\pcov\collect(\pcov\all) as $file => $lines) {
                $r = $rel($file);
                if ($r === null || preg_match('#^(vendor|tests|scripts/ci|node_modules)/#', $r)) {
                    continue;
                }
                // Two roots can hold the same file (the tree and a copy): a line counts if either executed it.
                foreach ($lines as $line => $hit) {
                    $keep[$r][$line] = max($keep[$r][$line] ?? -1, (int)$hit);
                }
            }
            $script = (string)($_SERVER['SCRIPT_FILENAME'] ?? '');
            $record = [
                'v'      => 2,
                'pid'    => getmypid(),
                'sapi'   => PHP_SAPI,
                'script' => $rel($script) ?? ($rel((string)realpath($script)) ?? basename($script)),
                'lines'  => (object)$keep,
            ];
            $dir = rtrim((string)getenv('OPNMGR_COVERAGE_DIR'), '/');
            $name = $dir . '/' . getmypid() . '-' . bin2hex(random_bytes(6)) . '.json';
            // A record that cannot be written is reported by the runner as missing data; say why here too.
            if (file_put_contents($name, json_encode($record), LOCK_EX) === false) {
                fwrite(STDERR, "coverage_prepend: could not write {$name}\n");
            }
        });
    });
}
