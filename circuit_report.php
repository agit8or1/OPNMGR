<?php
/**
 * ISP dispute report download (roadmap circuits.sla_reports, docs/CIRCUITS.md). Read-only:
 *   ?id=N&preset=last_month|custom[&from=&to=]&fmt=html|csv   built from current data for that period (circuit.view)
 *   ?id=N&kept=R&fmt=html|csv                                 a kept report, re-hashed before it is served
 * The circuit's customer must be in the caller's scope, and a kept report must belong to that circuit; anything else
 * is a 404 identical to a missing one. HTML is served under a CSP that allows no script.
 */
require_once __DIR__ . '/inc/bootstrap.php';
require_permission('circuit.view');
require_once __DIR__ . '/inc/circuits/report.php';

$notFound = function (): void {
    http_response_code(404);
    header('Content-Type: text/plain; charset=utf-8');
    echo 'Not found';
    exit;
};
$c = circuit_get_scoped((int)($_GET['id'] ?? 0));
if (!$c) { $notFound(); }
$fmt = ($_GET['fmt'] ?? 'html') === 'csv' ? 'csv' : 'html';
$send = function (string $bytes, string $name) use ($fmt): void {
    header('Content-Type: ' . ($fmt === 'csv' ? 'text/csv' : 'text/html') . '; charset=utf-8');
    header('Content-Length: ' . strlen($bytes));
    header('X-Content-Type-Options: nosniff');
    header('Cache-Control: private, no-store');
    header("Content-Security-Policy: default-src 'none'; style-src 'unsafe-inline'; sandbox");
    header('Content-Disposition: ' . ($fmt === 'html' ? 'inline' : 'attachment') . '; filename="' . $name . '.' . $fmt . '"');
    echo $bytes;
    exit;
};

if (isset($_GET['kept'])) {
    $s = db()->prepare('SELECT * FROM circuit_reports WHERE id = ? AND circuit_id = ? AND customer_id = ?');
    $s->execute([(int)$_GET['kept'], (int)$c['id'], (int)$c['customer_id']]);
    $row = $s->fetch(PDO::FETCH_ASSOC);
    if (!$row) { $notFound(); }
    try {
        $bytes = report_read_verified($row, $fmt);
    } catch (RuntimeException $e) {
        if ($e->getCode() !== 404) {
            audit_log('circuit.report_integrity_failed', ['success' => false, 'object_type' => 'circuit', 'object_id' => (string)$c['id'], 'customer_id' => (int)$c['customer_id'],
                'message' => 'Kept dispute report #' . (int)$row['id'] . ' does not match its recorded hash']);
            http_response_code(500);
            header('Content-Type: text/plain; charset=utf-8');
            echo 'This report failed its integrity check and was not served.';
            exit;
        }
        $notFound();
    }
    audit_log('circuit.report_download', ['object_type' => 'circuit', 'object_id' => (string)$c['id'], 'customer_id' => (int)$c['customer_id'], 'message' => 'Kept dispute report #' . (int)$row['id'] . ' downloaded']);
    $send($bytes, 'isp-report-' . (int)$row['id']);
}

try {
    $per = report_period_resolve(['preset' => (string)($_GET['preset'] ?? 'last_month'), 'from' => (string)($_GET['from'] ?? ''), 'to' => (string)($_GET['to'] ?? '')], $c['timezone']);
} catch (InvalidArgumentException $e) {
    http_response_code(400);
    header('Content-Type: text/plain; charset=utf-8');
    echo $e->getMessage();
    exit;
}
$built = circuit_report_build($c, $per['start'], $per['end'], time());
$send($fmt === 'csv' ? $built['csv'] : $built['html'], 'isp-report-circuit-' . (int)$c['id'] . '-' . gmdate('Ymd', $per['start']));
