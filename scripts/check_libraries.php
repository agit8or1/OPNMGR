<?php
/**
 * Are the PHP libraries in vendor/ at the versions composer.lock names (3.152.0)? vendor/ is not in git, so a pull can
 * raise a library (often a security fix) without installing it. Used by scripts/deploy.sh and scripts/install.sh.
 *
 *   php scripts/check_libraries.php            # exit 0: they match; exit 1: prints one line per library that does not
 */

require_once __DIR__ . '/../inc/cli_guard.php';
opnmgr_block_direct_web_access(__FILE__);
require_once __DIR__ . '/../inc/system_update.php';

$drift = sysupdate_library_drift(dirname(__DIR__));
foreach ($drift as $line) {
    echo $line, "\n";
}
exit($drift ? 1 : 0);
