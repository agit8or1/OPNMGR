<?php
/**
 * POST actions of onboarding.php. The page calls onboarding_post() only after require_permission('onboarding.manage')
 * and a valid CSRF token (pinned in tests/role_gate_test.php); every library writer below also re-checks the batch or
 * blueprint against the user's customer scope.
 */

require_once __DIR__ . '/onboarding_apply.php';
require_once __DIR__ . '/onboarding_report.php';

/** The CSV from an upload (bounded) or the paste box. */
function onboarding_csv_input(): string {
    $f = $_FILES['csv'] ?? null;
    if (is_array($f) && !empty($f['tmp_name']) && is_uploaded_file((string)$f['tmp_name'])) {
        // One byte more than the limit, so ob_parse_csv() refuses an oversized file without reading all of it.
        return (string)file_get_contents((string)$f['tmp_name'], false, null, 0, OB_CSV_MAX_BYTES + 1);
    }
    return (string)($_POST['csv_text'] ?? '');
}

/** Run one POST action; returns [ok, message, batch id to show]. */
function onboarding_post(string $action, int $batchId): array {
    $reason = (string)($_POST['reason'] ?? '');
    $blueprint = (int)($_POST['blueprint_id'] ?? 0) ?: null;
    if ($blueprint !== null && ob_blueprint_get($blueprint) === null) {
        return [false, 'Blueprint not found.', 0];
    }
    switch ($action) {
        case 'import_csv':
            $p = ob_parse_csv(onboarding_csv_input());
            $r = $p['ok'] ? ob_import('csv', $p['rows'], (string)($_FILES['csv']['name'] ?? 'pasted.csv'), $blueprint) : ['ok' => false, 'error' => $p['error']];
            break;
        case 'import_inventory':
            $r = ob_import('inventory', ob_inventory_input((array)($_POST['firewalls'] ?? []), $_POST), null, $blueprint);
            break;
        case 'apply':
            $r = ob_apply($batchId) + ['batch_id' => $batchId];
            break;
        case 'cancel':
            $r = ob_cancel($batchId, $reason) + ['batch_id' => $batchId];
            break;
        case 'rollback':
            $r = ob_rollback($batchId, $reason) + ['batch_id' => $batchId];
            break;
        case 'baseline':
            $r = ob_batch_get($batchId) === null ? ['ok' => false, 'error' => 'Batch not found.'] : ['ok' => true, 'batch_id' => $batchId, 'n' => ob_collect_baseline($batchId)];
            break;
        case 'blueprint_save':
            $r = ob_blueprint_save($_POST);
            break;
        case 'blueprint_delete':
            $r = ob_blueprint_delete((int)($_POST['blueprint'] ?? 0));
            break;
        default:
            $r = ['ok' => false, 'error' => 'Unknown action.'];
    }
    if (!$r['ok']) {
        return [false, $r['error'], $batchId];
    }
    if (in_array($action, ['import_csv', 'import_inventory'], true) && empty($r['reused'])) {
        ob_collect_baseline((int)$r['batch_id']);
    }
    $msg = match ($action) {
        'import_csv', 'import_inventory' => !empty($r['reused']) ? 'This input was already imported: showing that batch. Nothing changed.' : 'Imported as a draft. Review it, then apply.',
        'apply'    => 'Batch applied.',
        'cancel'   => 'Batch cancelled. Nothing was applied.',
        'rollback' => sprintf('Batch rolled back: %d undone, %d kept (see below).', count($r['undone'] ?? []), count($r['kept'] ?? [])),
        'baseline' => "Baseline refreshed from stored data for {$r['n']} row(s).",
        'blueprint_save' => 'Blueprint saved.',
        default    => 'Blueprint deleted.',
    };
    return [true, $msg, (int)($r['batch_id'] ?? $batchId)];
}
