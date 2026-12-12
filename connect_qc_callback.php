<?php
/**
 * Quick Connect callback (redirect_uri): the administrator's browser returns here from the other application.
 * The attempt must have been started in this same signed-in session; then the accept is verified, the peer's
 * discovery checked and the exchange sent (inc/connect/quick_connect.php). Nothing is approved here: both
 * administrators still compare the SAS and approve.
 */
require_once __DIR__ . '/inc/bootstrap.php';
require_permission('connect.manage');
require_once __DIR__ . '/inc/connect/quick_connect.php';

$actor = (string)($_SESSION['username'] ?? 'unknown');
try {
    if (!connect_enabled()) {
        throw new RuntimeException('Agit8or Connect is off.');
    }
    $r = connect_qc_callback((string)($_SERVER['REQUEST_URI'] ?? ''), session_id(), $actor);
    $_SESSION['connect_flash'] = ['success', "Quick Connect accepted by {$r['peer']}. Compare this code with the one it shows: {$r['sas']}, then approve on both sides and press Check status."];
} catch (Throwable $e) {
    $msg = $e instanceof \Agit8or\Connect\ConnectError ? $e->safeMessage . " ({$e->errorCode})" : $e->getMessage();
    $_SESSION['connect_flash'] = ['danger', 'Quick Connect failed: ' . $msg];
}
header('Location: /connected_applications.php', true, 303);
exit;
