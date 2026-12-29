<?php
/**
 * Retired (3.150.0). The customer portal was removed by owner decision: OPNManager is staff-only (docs/CUSTOMER_PORTAL.md).
 *
 * This file is kept only so an upgrade that copies files over an older installation without deleting anything replaces
 * the old portal page instead of leaving it runnable. It loads nothing, reads no session and answers 404 like a page that
 * never existed. Do not add code here.
 */
http_response_code(404);
header('Content-Type: text/plain; charset=utf-8');
header('Cache-Control: no-store');
header('X-Content-Type-Options: nosniff');
echo "Not found\n";
