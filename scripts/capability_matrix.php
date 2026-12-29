<?php
/**
 * Generate or check docs/CAPABILITY_MATRIX.md from inc/providers/capabilities.php.
 *
 *   php scripts/capability_matrix.php --write   regenerate the document
 *   php scripts/capability_matrix.php --check   exit 1 when the document is not what the data produces (CI)
 *   php scripts/capability_matrix.php --json    print the matrix as JSON
 *
 * Needs no database and no configuration: the matrix is the repository's record of evidence.
 */

if (PHP_SAPI !== 'cli') {
    http_response_code(404);
    exit;
}

$root = dirname(__DIR__);
require_once $root . '/inc/providers/capabilities.php';

$mode = $argv[1] ?? '--check';
$doc = $root . '/docs/CAPABILITY_MATRIX.md';
$md = provider_capability_markdown();

switch ($mode) {
    case '--write':
        file_put_contents($doc, $md);
        fwrite(STDOUT, "Wrote docs/CAPABILITY_MATRIX.md (" . count(provider_capability_matrix()) . " graded rows)\n");
        exit(0);
    case '--check':
        $current = is_file($doc) ? (string)file_get_contents($doc) : '';
        if ($current !== $md) {
            fwrite(STDERR, "docs/CAPABILITY_MATRIX.md is stale: run php scripts/capability_matrix.php --write\n");
            exit(1);
        }
        fwrite(STDOUT, "docs/CAPABILITY_MATRIX.md is current\n");
        exit(0);
    case '--json':
        fwrite(STDOUT, json_encode(['contract_version' => PROVIDER_CONTRACT_VERSION, 'rows' => provider_capability_matrix()],
            JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES) . "\n");
        exit(0);
    default:
        fwrite(STDERR, "usage: php scripts/capability_matrix.php --write|--check|--json\n");
        exit(2);
}
