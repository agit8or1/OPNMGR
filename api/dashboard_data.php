<?php
/**
 * Dashboard data (3.103.0): one request for the summary cards and every visible widget.
 *
 * POST application/json {csrf, widgets:[{id,type,config,params}], filters:{...}, kpis:bool, presentation:bool}
 *   -> {ok, generated_at, kpis, widgets:{id: data}, filters, filter_errors}
 * Filters are validated against the user's customer scope; one that is not allowed is dropped and reported, never
 * applied. Widgets the user may not see are refused per widget (inc/dashboard/data.php).
 */
require_once __DIR__ . '/../inc/bootstrap.php';
require_once __DIR__ . '/../inc/dashboard/data.php';
header('Content-Type: application/json');
header('Cache-Control: no-store');
require_permission('dashboard.view');

$raw = (string)file_get_contents('php://input', false, null, 0, 65537);
$in = strlen($raw) <= 65536 ? json_decode($raw, true) : null;
if ($_SERVER['REQUEST_METHOD'] !== 'POST' || !is_array($in) || !csrf_verify($in['csrf'] ?? '')) {
    http_response_code(400);
    echo json_encode(['ok' => false, 'error' => 'Invalid request']);
    exit;
}
session_write_close();   // read-only from here: do not hold the session lock while widgets load

$fv = dashboard_validate_filters($in['filters'] ?? []);
$widgets = is_array($in['widgets'] ?? null) ? $in['widgets'] : [];
try {
    $out = dashboard_data($widgets, $fv['filters'], !empty($in['kpis']), !empty($in['presentation']));
    echo json_encode(['ok' => true] + $out + ['filters' => $fv['filters'], 'filter_errors' => $fv['errors']], JSON_UNESCAPED_SLASHES | JSON_PARTIAL_OUTPUT_ON_ERROR);
} catch (Throwable $e) {
    error_log('dashboard_data: ' . $e->getMessage());
    http_response_code(500);
    echo json_encode(['ok' => false, 'error' => 'The dashboard data could not be loaded']);
}
