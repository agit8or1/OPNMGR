<?php
/**
 * Serve the uploaded logo (inc/branding.php).
 *
 * The bytes are a PNG this application re-encoded itself, so the type is fixed
 * and the browser is told not to guess. The URL carries a content hash, so the
 * response can be cached; a new upload changes the URL.
 */
require_once __DIR__ . '/inc/bootstrap.php';
require_once __DIR__ . '/inc/branding.php';
requireLogin();

$png = branding_logo_png();
if ($png === null) {
    http_response_code(404);
    header('Content-Type: text/plain; charset=utf-8');
    echo "No logo\n";
    exit;
}

header('Content-Type: image/png');
header('Content-Length: ' . strlen($png));
header('X-Content-Type-Options: nosniff');
header("Content-Security-Policy: default-src 'none'; sandbox");
header('Cache-Control: private, max-age=86400');
echo $png;
