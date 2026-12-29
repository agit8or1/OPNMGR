<?php
/**
 * offboarding.php for one customer: dependency preview, legal hold, consented export, the offboarding run and its
 * receipts. Called by the page after its permission and scope checks. Renders only.
 */

if (!function_exists('offb_view_customer')) {
    function offb_view_customer(array $customer, array $deps, array $runs, string $csrf): void {
        echo '<div class="row g-3 mb-3">';
        offb_view_dependencies($customer, $deps);
        offb_view_hold_export($customer, $csrf);
        echo '</div>';
        offb_view_run($customer, $runs, $csrf);
    }

    function offb_view_dependencies(array $customer, array $deps): void {
        $h = fn($s) => htmlspecialchars((string)$s, ENT_QUOTES, 'UTF-8');
        $count = fn($v) => $v === null ? 'n/a' : (string)(int)$v;
        $depRows = [
        'Sites' => $deps['sites'], 'Configuration backups (kept)' => $deps['backups_retained'], 'Reports (kept)' => $deps['reports'],
        'Enabled report schedules' => $deps['report_schedules'], 'Active report share links' => $deps['share_links'],
        'Enabled integration destinations' => $deps['integrations'], 'Active Connect mappings' => $deps['connect_mappings'],
        'Connect directory links (kept)' => $deps['connect_directory'], 'Enabled customer probes' => $deps['probes'],
        'Active API tokens of staff limited to this customer' => $deps['api_tokens'], 'Queued commands' => $deps['queued_commands'],
        'Pending window-update jobs' => $deps['window_update_jobs'], 'Audit entries (kept)' => $deps['audit_entries'],
    ];
        ?>
  <div class="col-lg-7"><div class="card h-100">
    <div class="card-header py-2"><h2 class="h6 mb-0">1. Dependency preview</h2></div>
    <div class="card-body small">
      <?php if (!empty($customer['offboarded_at'])): ?><div class="alert alert-secondary py-2">Offboarded <?= $h($customer['offboarded_at']) ?> by <?= $h($customer['offboarded_by']) ?>.</div><?php endif; ?>
      <div class="table-responsive" role="region" aria-label="What depends on this customer" tabindex="0">
        <table class="table table-sm mb-2"><tbody>
          <tr><th scope="row">Firewalls</th><td class="num text-end"><?= count($deps['firewalls']) ?></td></tr>
          <?php foreach ($depRows as $label => $v): ?><tr><th scope="row"><?= $h($label) ?></th><td class="num text-end"><?= $h($count($v)) ?></td></tr><?php endforeach; ?>
        </tbody></table>
      </div>
      <?php if ($deps['firewalls']): ?><ul class="mb-2"><?php foreach ($deps['firewalls'] as $f): ?>
        <li><?= $h($f['hostname']) ?> · <?= $f['agent_disabled_at'] ? 'agent access disabled ' . $h($f['agent_disabled_at']) : ((int)$f['has_agent_credentials'] === 1 ? 'agent credentials active' : 'no agent credentials') ?></li>
      <?php endforeach; ?></ul><?php endif; ?>
      <?php if ($deps['sole_scope_users']): ?><p class="mb-0 text-warning">Staff limited to this customer only: <?= $h(implode(', ', $deps['sole_scope_users'])) ?>. Their API tokens are revoked; the accounts are not changed - review them on Users.</p><?php endif; ?>
    </div>
  </div></div>
        <?php
    }

    function offb_view_hold_export(array $customer, string $csrf): void {
        $h = fn($s) => htmlspecialchars((string)$s, ENT_QUOTES, 'UTF-8');
        $cid = (int)$customer['id'];
        $hold = (int)$customer['legal_hold'] === 1;
        ?>
  <div class="col-lg-5 vstack gap-3">
    <form method="post" class="card">
      <div class="card-header py-2"><h2 class="h6 mb-0">2. Legal hold and retention</h2></div>
      <div class="card-body small vstack gap-2">
        <input type="hidden" name="csrf" value="<?= $h($csrf) ?>"><input type="hidden" name="customer_id" value="<?= $cid ?>"><input type="hidden" name="action" value="<?= $hold ? 'hold_clear' : 'hold_set' ?>">
        <p class="mb-0"><?= $hold ? 'On legal hold since ' . $h($customer['legal_hold_set_at']) . ' (' . $h($customer['legal_hold_reason']) . '): the customer, its firewalls and their backups cannot be deleted.' : 'No legal hold. Offboarding keeps all history either way; a hold also blocks deleting it later.' ?></p>
        <div><label class="form-label" for="hold-reason">Reason</label><input class="form-control form-control-sm" id="hold-reason" name="reason" maxlength="255" <?= $hold ? '' : 'required minlength="5"' ?>></div>
      </div>
      <div class="card-footer text-end"><button class="btn btn-sm <?= $hold ? 'btn-secondary' : 'btn-warning' ?>"><?= $hold ? 'Clear legal hold' : 'Set legal hold' ?></button></div>
    </form>
    <form method="post" class="card">
      <div class="card-header py-2"><h2 class="h6 mb-0">3. Consented export</h2></div>
      <div class="card-body small vstack gap-2">
        <input type="hidden" name="csrf" value="<?= $h($csrf) ?>"><input type="hidden" name="customer_id" value="<?= $cid ?>"><input type="hidden" name="action" value="export">
        <p class="mb-0">A JSON file of this customer's inventory and report metadata. It contains no credentials, keys, secrets or backup content. The export is audited.</p>
        <div class="form-check"><input class="form-check-input" type="checkbox" id="exp-consent" name="consent" value="1" required><label class="form-check-label" for="exp-consent">The customer has agreed to receive this data, or another lawful basis applies</label></div>
        <div><label class="form-label" for="exp-reason">Reason</label><input class="form-control form-control-sm" id="exp-reason" name="reason" required minlength="5" maxlength="255"></div>
      </div>
      <div class="card-footer text-end"><button class="btn btn-sm btn-secondary"><i class="fas fa-download" aria-hidden="true"></i>Export JSON</button></div>
    </form>
  </div>
        <?php
    }

    function offb_view_run(array $customer, array $runs, string $csrf): void {
        $h = fn($s) => htmlspecialchars((string)$s, ENT_QUOTES, 'UTF-8');
        $cid = (int)$customer['id'];
        ?>
<form method="post" class="card mb-3" data-confirm="Offboard <?= $h($customer['name']) ?>? Queued work is cancelled, tokens and links revoked and agent access disabled." data-confirm-danger>
  <div class="card-header py-2"><h2 class="h6 mb-0">4. Offboard</h2></div>
  <div class="card-body small vstack gap-2">
    <input type="hidden" name="csrf" value="<?= $h($csrf) ?>"><input type="hidden" name="customer_id" value="<?= $cid ?>"><input type="hidden" name="action" value="offboard">
    <p class="mb-0">Cancels queued commands and pending update jobs, disables report schedules, integrations, probes and Connect mappings, revokes share links and the API tokens of staff limited to this customer, and disables agent access on every firewall so a disconnected agent cannot fetch or replay work. Nothing is deleted. A receipt lists every step.</p>
    <div class="row g-2">
      <div class="col-md-6"><label class="form-label" for="off-name">Type the customer's name to confirm</label><input class="form-control form-control-sm" id="off-name" name="confirm_name" required autocomplete="off"></div>
      <div class="col-md-6"><label class="form-label" for="off-reason">Reason</label><input class="form-control form-control-sm" id="off-reason" name="reason" required minlength="10" maxlength="500"></div>
    </div>
  </div>
  <div class="card-footer text-end"><button class="btn btn-sm btn-danger">Offboard customer</button></div>
</form>

<div class="card">
  <div class="card-header py-2"><h2 class="h6 mb-0">Receipts</h2></div>
  <?php if (!$runs): ?><div class="card-body small text-muted">No offboarding run yet.</div><?php else: ?>
  <ul class="list-group list-group-flush small">
    <?php foreach ($runs as $r): ?><li class="list-group-item">#<?= (int)$r['id'] ?> · <?= $h($r['created_at']) ?> · <?= $h($r['run_by_username']) ?> · <?= $h($r['status']) ?> · <?= $h($r['reason']) ?>
      · <a href="/offboarding.php?receipt=<?= (int)$r['id'] ?>">Download receipt</a></li><?php endforeach; ?>
  </ul>
  <?php endif; ?>
</div>
        <?php
    }
}
