<?php
/**
 * Fleet > Onboarding (docs/ONBOARDING.md): guided, dry-run-first onboarding of an MSP customer's OPNsense and pfSense
 * firewalls. Import a CSV (or paste it) or pick firewalls that belong to no customer yet; every row is validated,
 * deduplicated and checked for conflicts; the preview shows permissions, blueprints, the read-only baseline and the
 * first-day report. Apply creates customers and sites and assigns firewalls; cancel and roll back undo exactly what a
 * batch did. Nothing is ever sent to a firewall.
 *
 * Every request needs onboarding.manage (administrators and technicians); every POST is CSRF-checked before any
 * change. A batch outside the user's customer scope answers exactly like one that does not exist (404).
 */
require_once __DIR__ . '/inc/bootstrap.php';
require_once __DIR__ . '/inc/onboarding_apply.php';
require_once __DIR__ . '/inc/onboarding_report.php';
require_once __DIR__ . '/inc/onboarding_page_actions.php';
require_once __DIR__ . '/inc/onboarding_page_index.php';
require_once __DIR__ . '/inc/onboarding_page_batch.php';
require_permission('onboarding.manage');

$h = fn($s) => htmlspecialchars((string)$s, ENT_QUOTES, 'UTF-8');
$notice = null;
$noticeType = 'info';
$batchId = (int)($_GET['batch'] ?? 0);

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    if (!csrf_verify((string)($_POST['csrf'] ?? ''))) {
        http_response_code(403);
        [$notice, $noticeType] = ['Invalid CSRF token.', 'danger'];
    } else {
        [$ok, $notice, $batchId] = onboarding_post((string)($_POST['action'] ?? ''), (int)($_POST['batch_id'] ?? 0));
        $noticeType = $ok ? 'success' : 'danger';
        if (!$ok) {
            http_response_code(in_array($notice, ['Batch not found.', 'Blueprint not found.'], true) ? 404 : 422);
        }
    }
}

$batch = $batchId > 0 ? ob_batch_get($batchId) : null;
if ($batchId > 0 && $batch === null) {
    http_response_code(404);
    [$notice, $noticeType] = ['Batch not found.', 'danger'];
}
$rows = $batch !== null ? ob_batch_rows((int)$batch['id']) : [];

if ($batch !== null && ($_GET['download'] ?? '') === 'report') {
    header('Content-Type: application/json');
    header('Content-Disposition: attachment; filename="onboarding-batch-' . (int)$batch['id'] . '-first-day.json"');
    echo json_encode(['batch' => (int)$batch['id'], 'status' => $batch['status']] + ob_first_day_report((int)$batch['id']), JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES);
    exit;
}

$tone = fn(string $s) => match ($s) {
    'valid', 'applied', 'ok', 'draft' => 'success', 'unchanged', 'info' => 'info', 'duplicate', 'warning', 'cancelled' => 'warning',
    'invalid', 'conflict', 'danger', 'error', 'rolled_back' => 'danger', default => 'neutral',
};
$page_title = $batch !== null ? 'Onboarding batch #' . (int)$batch['id'] : 'Onboarding';
$csrf = csrf_token();
include __DIR__ . '/inc/header.php';
?>
<div class="page-header">
  <h1><?= $batch !== null ? 'Onboarding batch #' . (int)$batch['id'] : 'Onboarding' ?></h1>
  <div class="page-actions">
    <?php if ($batch !== null): ?><a class="btn btn-secondary" href="/onboarding.php"><i class="fas fa-arrow-left" aria-hidden="true"></i>All batches</a>
    <a class="btn btn-secondary" href="/onboarding.php?batch=<?= (int)$batch['id'] ?>&amp;download=report"><i class="fas fa-download" aria-hidden="true"></i>First-day report (JSON)</a><?php endif; ?>
  </div>
  <p class="page-description">Bring a customer's OPNsense and pfSense firewalls under management in steps you can check: import, validate, preview, apply. Every import is a dry run until you apply it, and an applied batch can be rolled back. Nothing is sent to a firewall.</p>
</div>
<?php if ($notice !== null): ?><div class="alert alert-<?= $h($noticeType) ?>" role="status"><?= $h($notice) ?></div><?php endif; ?>

<?php if ($batch === null): ?>
<?php ob_view_index($csrf, $tone); ?>
<?php else: ?>
<?php ob_view_batch($batch, $rows, $csrf, $tone); ?>
<?php endif; ?>
<?php include __DIR__ . '/inc/footer.php'; ?>
