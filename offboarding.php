<?php
/**
 * Customers > Offboarding (docs/ONBOARDING.md, "Offboarding"): hand a customer over when they leave the MSP.
 * Dependency preview, legal hold, consented export, then one confirmed run that drains queued work, revokes tokens and
 * share links, disables integrations, probes, Connect mappings and agent access, and stores a receipt. Nothing is
 * deleted and nothing is reassigned to another customer. Library: inc/offboarding.php.
 *
 * Administrators only (customer.offboard), every POST CSRF-checked first. A customer outside the user's scope answers
 * like one that does not exist.
 */
require_once __DIR__ . '/inc/bootstrap.php';
require_once __DIR__ . '/inc/offboarding.php';
require_once __DIR__ . '/inc/offboarding_page_customer.php';
require_permission('customer.offboard');

$h = fn($s) => htmlspecialchars((string)$s, ENT_QUOTES, 'UTF-8');
$notice = null;
$noticeType = 'info';
$cid = (int)($_GET['customer_id'] ?? $_POST['customer_id'] ?? 0);
$receiptId = (int)($_GET['receipt'] ?? 0);

if ($receiptId > 0) {
    $run = offb_receipt($receiptId);
    if ($run === null) {
        http_response_code(404);
        header('Content-Type: application/json');
        echo json_encode(['success' => false, 'error' => 'Receipt not found']);
        exit;
    }
    header('Content-Type: application/json');
    header('Content-Disposition: attachment; filename="offboarding-receipt-' . $receiptId . '.json"');
    echo json_encode(['receipt_id' => $receiptId, 'created_at' => $run['created_at'], 'status' => $run['status']]
        + (json_decode((string)$run['receipt_json'], true) ?: []), JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE);
    exit;
}

$customer = $cid > 0 ? offb_customer($cid) : null;
if ($cid > 0 && $customer === null) {
    http_response_code(404);
    [$notice, $noticeType] = ['Customer not found.', 'danger'];
}

if ($_SERVER['REQUEST_METHOD'] === 'POST' && $customer !== null) {
    $action = (string)($_POST['action'] ?? '');
    if (!csrf_verify((string)($_POST['csrf'] ?? ''))) {
        http_response_code(403);
        [$notice, $noticeType] = ['Invalid CSRF token.', 'danger'];
    } elseif ($action === 'hold_set' || $action === 'hold_clear') {
        $r = offb_set_hold($cid, $action === 'hold_set', (string)($_POST['reason'] ?? ''));
        [$notice, $noticeType] = $r['ok'] ? [$action === 'hold_set' ? 'Legal hold set.' : 'Legal hold cleared.', 'success'] : [$r['error'], 'danger'];
    } elseif ($action === 'export') {
        $r = offb_export($cid, ($_POST['consent'] ?? '') === '1', (string)($_POST['reason'] ?? ''));
        if ($r['ok']) {
            header('Content-Type: application/json');
            header('Content-Disposition: attachment; filename="' . $r['filename'] . '"');
            echo $r['json'];
            exit;
        }
        [$notice, $noticeType] = [$r['error'], 'danger'];
    } elseif ($action === 'offboard') {
        $r = offb_run($cid, (string)($_POST['reason'] ?? ''), (string)($_POST['confirm_name'] ?? ''));
        [$notice, $noticeType] = $r['ok'] ? ["Customer offboarded. Receipt #{$r['run_id']} is listed below.", 'success'] : [$r['error'], 'danger'];
    } else {
        [$notice, $noticeType] = ['Unknown action.', 'danger'];
    }
    if ($noticeType === 'danger' && $notice !== 'Invalid CSRF token.') {
        http_response_code(422);
    }
    $customer = offb_customer($cid);
}

$deps = $customer !== null ? offb_dependencies($cid) : null;
$runs = $customer !== null ? offb_runs($cid) : [];
$customers = $customer === null ? customer_list() : [];
$page_title = $customer !== null ? 'Offboard ' . $customer['name'] : 'Customer offboarding';
$csrf = csrf_token();
include __DIR__ . '/inc/header.php';
?>
<div class="page-header">
  <h1><?= $customer !== null ? 'Offboard ' . $h($customer['name']) : 'Customer offboarding' ?></h1>
  <div class="page-actions"><?php if ($customer !== null): ?><a class="btn btn-secondary" href="/offboarding.php"><i class="fas fa-arrow-left" aria-hidden="true"></i>All customers</a><?php endif; ?></div>
  <p class="page-description">When a customer leaves: see what depends on them, place a legal hold if records must be kept, export their inventory with consent, then drain and revoke everything that could still act for them. History is kept and nothing is moved to another customer.</p>
</div>
<?php if ($notice !== null): ?><div class="alert alert-<?= $h($noticeType) ?>" role="status"><?= $h($notice) ?></div><?php endif; ?>

<?php if ($customer === null): ?>
<div class="card">
  <div class="table-responsive" role="region" aria-label="Customers" tabindex="0">
    <table class="table mb-0">
      <thead><tr><th scope="col">Customer</th><th scope="col" class="num text-end">Firewalls</th><th scope="col">State</th></tr></thead>
      <tbody>
      <?php foreach ($customers as $c): ?>
        <tr><td><a href="/offboarding.php?customer_id=<?= (int)$c['id'] ?>"><?= $h($c['name']) ?></a></td><td class="num text-end"><?= (int)$c['firewall_count'] ?></td>
          <td><?= !empty($c['offboarded_at']) ? '<span class="status-badge tone-neutral">offboarded</span>' : '<span class="status-badge tone-success">active</span>' ?>
            <?= !empty($c['legal_hold']) ? '<span class="status-badge tone-warning">legal hold</span>' : '' ?></td></tr>
      <?php endforeach; ?>
      </tbody>
    </table>
  </div>
</div>
<?php else: ?>
<?php offb_view_customer($customer, $deps, $runs, $csrf); ?>
<?php endif; ?>
<?php include __DIR__ . '/inc/footer.php'; ?>
