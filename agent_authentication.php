<?php
/**
 * Agent authentication: the mode in force, configuration validation, the
 * inventory of firewalls by how their agent authenticates, legacy exemptions
 * and credential rotation (3.85.0).
 */
require_once __DIR__ . '/inc/bootstrap.php';
require_permission('security.manage');
require_once __DIR__ . '/inc/agent_auth_policy.php';

$actor = (string)($_SESSION['username'] ?? 'unknown') . ' (web)';
$notice = '';
$noticeType = 'info';

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    if (!csrf_verify($_POST['csrf'] ?? '')) {
        $notice = 'Invalid CSRF token.';
        $noticeType = 'danger';
    } else {
        $action = (string)($_POST['action'] ?? '');
        $fw = (int)($_POST['firewall_id'] ?? 0);
        $r = ['ok' => false, 'error' => 'Unknown action.'];
        switch ($action) {
            case 'set_mode':
                $mode = (string)($_POST['mode'] ?? '');
                $confirm = trim((string)($_POST['confirm'] ?? ''));
                if ($mode !== AGENT_AUTH_DEFAULT_MODE && $confirm !== $mode) {
                    $r = ['ok' => false, 'error' => "Type {$mode} in the confirmation box to weaken agent authentication."];
                } else {
                    $r = agent_auth_set_mode($mode, $actor, (string)($_POST['reason'] ?? ''), 'admin');
                    if ($r['ok']) {
                        $r['error'] = '';
                        $notice = "Agent authentication mode is now {$r['mode']}.";
                    }
                }
                break;
            case 'remediate':
                // One-click fix from the warning banner (3.85.1). The server
                // re-checks that no enrolled firewall would be refused.
                $r = agent_auth_remediate($actor);
                $notice = $r['ok'] ? ($r['changed'] ? 'Agent authentication is now require_signed.' : 'Nothing to fix: require_signed is already configured.') : '';
                break;
            case 'exempt':
                $r = agent_auth_set_exemption($fw, (int)($_POST['days'] ?? 0), (string)($_POST['reason'] ?? ''), $actor);
                $notice = $r['ok'] ? 'Legacy exemption granted.' : '';
                break;
            case 'clear_exempt':
                $r = agent_auth_clear_exemption($fw, $actor);
                $notice = 'Exemption removed.';
                break;
            case 'rotate':
                $r = agent_auth_request_rotation($fw, $actor);
                $notice = $r['ok'] ? 'Rotation requested. The agent receives the new credentials on its next check-in; the old pair stops working once it uses them.' : '';
                break;
            case 'cancel_rotate':
                $r = agent_auth_cancel_rotation($fw, $actor);
                $notice = 'Rotation cancelled.';
                break;
        }
        if (!$r['ok']) {
            $notice = $r['error'];
            $noticeType = 'danger';
        } elseif ($noticeType !== 'danger') {
            $noticeType = 'success';
        }
    }
}

$check = agent_auth_validate_config();
$policy = $check['policy'];
$inventory = [];
try {
    $inventory = agent_auth_inventory();
} catch (Throwable $e) {
    $check['errors'][] = 'Inventory unavailable: run scripts/migrate.php.';
}
$sum = agent_auth_inventory_summary($inventory);
$h = fn($s) => htmlspecialchars((string)$s, ENT_QUOTES, 'UTF-8');
$methodLabel = [
    'signed'           => ['Signed', 'success'],
    'api_key_only'     => ['API key only (legacy)', 'warning'],
    'hardware_id_only' => ['Hardware ID only (legacy)', 'danger'],
    'not_enrolled'     => ['Not enrolled', 'secondary'],
];

include __DIR__ . '/inc/header.php';
?>
<div class="page-header"><h1>Agent authentication</h1>
  <div class="page-actions"><a href="settings.php" class="btn btn-outline-light btn-sm"><i class="fas fa-arrow-left me-1"></i>Settings</a></div>
  <p class="page-description">How firewall agents prove who they are when they check in, and any temporary exemptions.</p>
</div>
<?php if ($notice !== ''): ?>
  <div class="alert alert-<?= $h($noticeType) ?>"><?= $h($notice) ?></div>
<?php endif; ?>

<div class="row g-3">
  <div class="col-lg-5">
    <div class="card p-3 h-100">
      <h2 class="h6 mb-2">Mode in force</h2>
      <div class="mb-2">
        <span class="status-badge tone-<?= $policy['secure'] ? 'success' : 'danger' ?> fs-6"><?= $h($policy['mode']) ?></span>
        <?php if ($policy['status'] !== 'ok'): ?>
          <span class="status-badge tone-warning ms-1">stored: <?= $h($policy['stored'] ?? 'none') ?> (<?= $h($policy['status']) ?>)</span>
        <?php endif; ?>
      </div>
      <?php if (!empty($policy['ack'])): ?>
        <div class="small text-muted mb-2">Acknowledged by <?= $h($policy['ack']['by']) ?> on <?= $h($policy['ack']['at']) ?> (<?= $h($policy['ack']['source']) ?>)<?= $policy['ack']['reason'] !== '' ? ': ' . $h($policy['ack']['reason']) : '' ?></div>
      <?php endif; ?>
      <?php foreach ($check['errors'] as $e): ?><div class="alert alert-danger py-1 px-2 small mb-1"><?= $h($e) ?></div><?php endforeach; ?>
      <?php foreach ($check['warnings'] as $w): ?><div class="alert alert-warning py-1 px-2 small mb-1"><?= $h($w) ?></div><?php endforeach; ?>
      <?php if ($check['ok'] && !$check['warnings']): ?><div class="text-success small mb-2">Configuration valid.</div><?php endif; ?>

      <form method="post" class="mt-2">
        <input type="hidden" name="csrf" value="<?= $h(csrf_token()) ?>">
        <input type="hidden" name="action" value="set_mode">
        <label class="form-label small mb-1" for="mode">Change mode</label>
        <select name="mode" id="mode" class="form-select form-select-sm mb-2">
          <option value="require_signed">require_signed (recommended): every request signed</option>
          <option value="prefer_signed">prefer_signed (legacy): unsigned until an agent has signed once</option>
          <option value="compatibility">compatibility (legacy): signatures never required</option>
        </select>
        <input name="reason" class="form-control form-control-sm mb-2" maxlength="255" placeholder="Reason (required to weaken)">
        <input name="confirm" class="form-control form-control-sm mb-2" placeholder="To weaken, type the mode name to confirm" autocomplete="off">
        <button class="btn btn-primary btn-sm">Save mode</button>
      </form>
      <div class="small text-muted mt-2">
        <?= (int)$sum['refused_under_require_signed'] ?> enrolled firewall(s) would be refused under require_signed right now.
        See <code>docs/AGENT_AUTH_MIGRATION.md</code> for the migration steps.
      </div>
    </div>
  </div>
  <div class="col-lg-7">
    <div class="card p-3 h-100">
      <h2 class="h6 mb-2">Fleet</h2>
      <div class="d-flex flex-wrap gap-3 small">
        <div><span class="fw-bold text-success"><?= (int)$sum['signed'] ?></span> signed</div>
        <div><span class="fw-bold text-warning"><?= (int)$sum['legacy'] ?></span> legacy</div>
        <div><span class="fw-bold"><?= (int)$sum['exempt'] ?></span> exempt</div>
        <div><span class="fw-bold"><?= (int)$sum['not_enrolled'] ?></span> not enrolled</div>
        <div><span class="fw-bold"><?= (int)$sum['rotation_pending'] ?></span> rotation pending</div>
      </div>
    </div>
  </div>
</div>

<div class="card p-3 mt-3">
  <h2 class="h6 mb-2">Inventory</h2>
  <div class="table-responsive">
  <table class="table table-sm table-dark align-middle mb-0">
    <thead><tr><th scope="col">Firewall</th><th scope="col">Agent</th><th scope="col">Authenticates with</th><th scope="col">Last signed</th><th scope="col">Failures</th><th scope="col">Exemption</th><th scope="col">Credentials</th></tr></thead>
    <tbody>
    <?php foreach ($inventory as $r): [$lbl, $cls] = $methodLabel[$r['method']]; ?>
      <tr>
        <td><a href="firewall_details.php?id=<?= (int)$r['id'] ?>"><?= $h($r['hostname']) ?></a></td>
        <td class="small"><?= $h($r['agent_version'] ?? '-') ?></td>
        <td><span class="status-badge tone-<?= $cls ?>"><?= $h($lbl) ?></span>
            <?php if ($r['refused_under_require_signed']): ?><div class="small text-danger">refused under require_signed</div><?php endif; ?></td>
        <td class="small"><?= $h($r['agent_last_signed_at'] ?? 'never') ?></td>
        <td class="small"><?= (int)$r['agent_auth_failures'] ?></td>
        <td class="small">
          <?php if ($r['exempt']): ?>
            until <?= $h($r['agent_auth_legacy_until']) ?><br><span class="text-muted"><?= $h($r['agent_auth_legacy_reason']) ?> (<?= $h($r['agent_auth_legacy_set_by']) ?>)</span>
            <form method="post" class="d-inline"><input type="hidden" name="csrf" value="<?= $h(csrf_token()) ?>"><input type="hidden" name="action" value="clear_exempt"><input type="hidden" name="firewall_id" value="<?= (int)$r['id'] ?>"><button class="btn btn-link btn-sm p-0">remove</button></form>
          <?php elseif ($r['method'] !== 'not_enrolled'): ?>
            <form method="post" class="d-flex gap-1">
              <input type="hidden" name="csrf" value="<?= $h(csrf_token()) ?>"><input type="hidden" name="action" value="exempt"><input type="hidden" name="firewall_id" value="<?= (int)$r['id'] ?>">
              <input type="number" name="days" min="1" max="<?= AGENT_AUTH_MAX_EXEMPTION_DAYS ?>" value="7" class="form-control form-control-sm input-w-narrow" aria-label="Days">
              <input name="reason" class="form-control form-control-sm" placeholder="Reason" aria-label="Reason" required minlength="10">
              <button class="btn btn-outline-warning btn-sm">Exempt</button>
            </form>
          <?php endif; ?>
        </td>
        <td class="small">
          <?php if ($r['rotation_pending']): ?>
            pending since <?= $h($r['agent_credentials_rotation_requested_at']) ?>
            <form method="post" class="d-inline"><input type="hidden" name="csrf" value="<?= $h(csrf_token()) ?>"><input type="hidden" name="action" value="cancel_rotate"><input type="hidden" name="firewall_id" value="<?= (int)$r['id'] ?>"><button class="btn btn-link btn-sm p-0">cancel</button></form>
          <?php elseif ($r['has_credentials']): ?>
            <?= $r['agent_credentials_rotated_at'] ? 'rotated ' . $h($r['agent_credentials_rotated_at']) : '' ?>
            <form method="post" class="d-inline"><input type="hidden" name="csrf" value="<?= $h(csrf_token()) ?>"><input type="hidden" name="action" value="rotate"><input type="hidden" name="firewall_id" value="<?= (int)$r['id'] ?>"><button class="btn btn-outline-light btn-sm py-0">Rotate</button></form>
          <?php else: ?>-<?php endif; ?>
        </td>
      </tr>
    <?php endforeach; ?>
    <?php if (!$inventory): ?><tr><td colspan="7" class="text-muted">No firewalls.</td></tr><?php endif; ?>
    </tbody>
  </table>
  </div>
</div>
<?php include __DIR__ . '/inc/footer.php'; ?>
