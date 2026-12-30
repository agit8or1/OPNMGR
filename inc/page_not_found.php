<?php
/**
 * A 404 page in the console shell, for pages whose object is missing or outside the caller's customer scope (the two
 * must look the same). Set $nf_title and $nf_message, include this file; it ends the request.
 */
http_response_code(404);
$page_title = (string)($nf_title ?? 'Not found');
include __DIR__ . '/header.php';
echo '<div class="page-header"><h1>' . htmlspecialchars($page_title, ENT_QUOTES, 'UTF-8') . '</h1></div><div class="alert alert-warning" role="status">'
    . htmlspecialchars((string)($nf_message ?? 'This item does not exist or is outside your customer scope.'), ENT_QUOTES, 'UTF-8') . '</div>';
include __DIR__ . '/footer.php';
exit;
