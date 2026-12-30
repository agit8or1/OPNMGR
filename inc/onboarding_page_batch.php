<?php
/**
 * onboarding.php for one batch: actions, rows with their status, permission preview, blueprint preview, read-only
 * baseline and the first-day report. Called by the page after its permission and scope checks. Renders only.
 */

if (!function_exists('ob_view_batch')) {
    function ob_view_batch(array $batch, array $rows, string $csrf, callable $tone): void {
        $fwNames = [];
        foreach ($rows as $r) {
            if ($r['firewall_id'] !== null) {
                $s = db()->prepare('SELECT hostname FROM firewalls WHERE id = ?');
                $s->execute([(int)$r['firewall_id']]);
                $fwNames[(int)$r['firewall_id']] = (string)$s->fetchColumn();
            }
        }
        $blocking = count(array_filter($rows, fn($r) => in_array($r['status'], ['invalid', 'conflict'], true)));
        ob_view_batch_actions($batch, $blocking, $csrf, $tone);
        ob_view_rollback(json_decode((string)$batch['rollback_json'], true) ?: null);
        ob_view_batch_rows($rows, $fwNames, $tone);
        ob_view_batch_previews(ob_permission_preview($rows), ob_blueprint_preview($batch, $rows));
        ob_view_first_day(ob_first_day_report((int)$batch['id']), $tone);
    }

    function ob_view_batch_actions(array $batch, int $blocking, string $csrf, callable $tone): void {
        $h = fn($s) => htmlspecialchars((string)$s, ENT_QUOTES, 'UTF-8');
        $bid = (int)$batch['id'];
        $status = (string)$batch['status'];
        ?>
<div class="card mb-3">
  <div class="card-body d-flex flex-wrap gap-3 align-items-center justify-content-between">
    <div>
      <span class="status-badge tone-<?= $tone($status) ?>"><?= $h(str_replace('_', ' ', $status)) ?></span>
      <span class="small text-muted ms-2"><?= $h($batch['source']) ?><?= $batch['filename'] ? ' · ' . $h($batch['filename']) : '' ?> · <?= (int)$batch['row_count'] ?> row(s) · created <?= $h($batch['created_at']) ?> by <?= $h($batch['created_by_username']) ?></span>
      <?php if ($batch['applied_at']): ?><div class="small text-muted">Applied <?= $h($batch['applied_at']) ?> by <?= $h($batch['applied_by']) ?></div><?php endif; ?>
      <?php if ($batch['cancelled_at']): ?><div class="small text-muted">Cancelled <?= $h($batch['cancelled_at']) ?> by <?= $h($batch['cancelled_by']) ?><?= $batch['cancel_reason'] ? ': ' . $h($batch['cancel_reason']) : '' ?></div><?php endif; ?>
      <?php if ($batch['rolled_back_at']): ?><div class="small text-muted">Rolled back <?= $h($batch['rolled_back_at']) ?> by <?= $h($batch['rolled_back_by']) ?></div><?php endif; ?>
    </div>
    <div class="d-flex flex-wrap gap-2">
      <form method="post"><input type="hidden" name="csrf" value="<?= $h($csrf) ?>"><input type="hidden" name="action" value="baseline"><input type="hidden" name="batch_id" value="<?= $bid ?>">
        <button class="btn btn-secondary btn-sm"><i class="fas fa-rotate" aria-hidden="true"></i>Refresh baseline</button></form>
      <?php if ($status === 'draft'): ?>
      <form method="post" data-confirm="Apply batch #<?= $bid ?>? Customers and sites are created and firewalls assigned as previewed."><input type="hidden" name="csrf" value="<?= $h($csrf) ?>"><input type="hidden" name="action" value="apply"><input type="hidden" name="batch_id" value="<?= $bid ?>">
        <button class="btn btn-primary btn-sm" <?= $blocking ? 'disabled' : '' ?>><i class="fas fa-check" aria-hidden="true"></i>Apply</button></form>
      <form method="post" class="d-flex gap-1"><input type="hidden" name="csrf" value="<?= $h($csrf) ?>"><input type="hidden" name="action" value="cancel"><input type="hidden" name="batch_id" value="<?= $bid ?>">
        <label class="visually-hidden" for="ob-cancel-reason">Reason for cancelling</label><input class="form-control form-control-sm" id="ob-cancel-reason" name="reason" placeholder="Reason (optional)" maxlength="255">
        <button class="btn btn-secondary btn-sm">Cancel batch</button></form>
      <?php elseif ($status === 'applied'): ?>
      <form method="post" class="d-flex gap-1" data-confirm="Roll back batch #<?= $bid ?>? Only what this batch created is undone." data-confirm-danger><input type="hidden" name="csrf" value="<?= $h($csrf) ?>"><input type="hidden" name="action" value="rollback"><input type="hidden" name="batch_id" value="<?= $bid ?>">
        <label class="visually-hidden" for="ob-rb-reason">Reason for the rollback</label><input class="form-control form-control-sm" id="ob-rb-reason" name="reason" placeholder="Reason (required)" required maxlength="255">
        <button class="btn btn-danger btn-sm">Roll back</button></form>
      <?php endif; ?>
    </div>
  </div>
  <?php if ($status === 'draft' && $blocking): ?><div class="card-footer small text-danger"><?= $blocking ?> row(s) are invalid or in conflict. Correct the file and import it again; this draft cannot be applied.</div><?php endif; ?>
</div>
        <?php
    }

    function ob_view_rollback(?array $rollback): void {
        $h = fn($s) => htmlspecialchars((string)$s, ENT_QUOTES, 'UTF-8');
        if (!$rollback) {
            return;
        }
        ?>
<div class="card mb-3"><div class="card-header py-2"><h2 class="h6 mb-0">Rollback record</h2></div><div class="card-body small">
  <p class="mb-1">Reason: <?= $h($rollback['reason'] ?? '') ?></p>
  <?php foreach (['undone' => 'Undone', 'kept' => 'Kept'] as $k => $label): ?>
    <div class="fw-medium"><?= $label ?> (<?= count($rollback[$k] ?? []) ?>)</div>
    <ul class="mb-2"><?php foreach (($rollback[$k] ?? []) as $e): ?><li><?= $h($e['what']) ?> <?= $h(json_encode(array_diff_key($e, ['what' => 1]), JSON_UNESCAPED_SLASHES)) ?></li><?php endforeach; ?></ul>
  <?php endforeach; ?>
</div></div>
        <?php
    }

    function ob_view_batch_rows(array $rows, array $fwNames, callable $tone): void {
        $h = fn($s) => htmlspecialchars((string)$s, ENT_QUOTES, 'UTF-8');
        ?>
<div class="card mb-3">
  <div class="card-header py-2"><h2 class="h6 mb-0">Rows</h2></div>
  <div class="table-responsive" role="region" aria-label="Batch rows" tabindex="0">
    <table class="table table-sm align-middle mb-0">
      <thead><tr><th scope="col">Line</th><th scope="col">Customer / site</th><th scope="col">Firewall</th><th scope="col">Circuit</th><th scope="col">Status</th><th scope="col">Notes</th><th scope="col">Baseline (stored data)</th></tr></thead>
      <tbody>
      <?php foreach ($rows as $r): $b = $r['baseline']; ?>
        <tr>
          <td class="num"><?= (int)$r['line_no'] ?></td>
          <td class="small"><?= $h($r['customer_name']) ?><?= $r['customer_id'] === null ? ' <span class="text-muted">(new)</span>' : '' ?> / <?= $h($r['site_name']) ?><?= $r['site_id'] === null ? ' <span class="text-muted">(new)</span>' : '' ?>
            <?= $r['timezone'] ? '<div class="text-muted">' . $h($r['timezone']) . '</div>' : '' ?></td>
          <td class="small"><?= $r['firewall_id'] !== null ? '<a href="/firewall_details.php?id=' . (int)$r['firewall_id'] . '">' . $h($fwNames[(int)$r['firewall_id']] ?? ('#' . $r['firewall_id'])) . '</a>' : '<span class="text-muted">' . $h($r['identity'] ?? 'none') . '</span>' ?>
            <?= $r['lan_subnet'] ? '<div class="text-muted font-monospace">' . $h($r['lan_subnet']) . '</div>' : '' ?></td>
          <td class="small"><?= $h(implode(' · ', array_map('strval', $r['circuit']))) ?></td>
          <td><span class="status-badge tone-<?= $tone((string)$r['status']) ?>"><?= $h(str_replace('_', ' ', $r['status'])) ?></span></td>
          <td class="small"><?php foreach ($r['messages'] as $m): ?><div class="text-<?= $m['level'] === 'error' ? 'danger' : ($m['level'] === 'warning' ? 'warning' : 'muted') ?>"><?= $h($m['text']) ?></div><?php endforeach; ?></td>
          <td class="small text-muted"><?php if ($b): ?>check-in <?= $h($b['last_checkin'] ?? 'never') ?> · agent <?= $h($b['agent_version'] ?? '?') ?> · <?= $b['backup'] ? 'backup ' . $h($b['backup']['created_at']) . ((int)$b['backup']['validated'] === 1 ? ' (parsed)' : ' (did not parse)') : 'no backup' ?><?php else: ?>-<?php endif; ?></td>
        </tr>
      <?php endforeach; ?>
      </tbody>
    </table>
  </div>
</div>
        <?php
    }

    function ob_view_batch_previews(array $perm, array $bpPreview): void {
        $h = fn($s) => htmlspecialchars((string)$s, ENT_QUOTES, 'UTF-8');
        ?>
<div class="row g-3 mb-3">
  <div class="col-lg-6"><div class="card h-100"><div class="card-header py-2"><h2 class="h6 mb-0">Permission preview</h2></div><div class="card-body small">
    <p class="text-muted">Who can see these customers' firewalls once the batch is applied. Technicians and administrators can also change them.</p>
    <?php foreach ($perm as $p): ?>
      <div class="fw-medium"><?= $h($p['customer']) ?><?= $p['new'] ? ' (new customer)' : '' ?></div>
      <ul class="mb-2"><?php foreach ($p['users'] as $u): ?><li><?= $h($u['username']) ?> · <?= $h($u['role']) ?> · <?= $h($u['basis']) ?><?= $u['can_change'] ? '' : ' · view only' ?></li><?php endforeach; ?></ul>
    <?php endforeach; ?>
    <?php if (!$perm): ?><p class="text-muted mb-0">No valid rows.</p><?php endif; ?>
  </div></div></div>
  <div class="col-lg-6"><div class="card h-100"><div class="card-header py-2"><h2 class="h6 mb-0">Blueprint preview (not applied, nothing pushed)</h2></div><div class="card-body small">
    <?php if (!$bpPreview): ?><p class="text-muted mb-0">No blueprint on this batch.</p><?php endif; ?>
    <?php foreach ($bpPreview as $p): ?>
      <div class="fw-medium">Line <?= (int)$p['line'] ?>: <?= $h($p['customer']) ?> / <?= $h($p['site']) ?> · <?= $h($p['blueprint']) ?></div>
      <div>LAN: <span class="font-monospace"><?= $h($p['lan'] ?? '(no template)') ?></span><?= $p['note'] ? ' <span class="text-warning">' . $h($p['note']) . '</span>' : '' ?></div>
      <ul class="mb-2"><?php foreach ($p['exceptions'] as $e): ?><li><?= $h($e['name']) ?>: <?= $h($e['protocol']) ?>/<?= $h($e['port']) ?> from <span class="font-monospace"><?= $h($e['rendered_source']) ?></span></li><?php endforeach; ?></ul>
    <?php endforeach; ?>
  </div></div></div>
</div>
        <?php
    }

    function ob_view_first_day(array $report, callable $tone): void {
        $h = fn($s) => htmlspecialchars((string)$s, ENT_QUOTES, 'UTF-8');
        $sections = ['firmware' => 'Firmware', 'backups' => 'Backup quality', 'exposure' => 'Management exposure', 'ha' => 'HA health',
                     'address_conflicts' => 'Conflicting address space (same customer)', 'missing_evidence' => 'Missing evidence'];
        ?>
<div class="card">
  <div class="card-header py-2"><h2 class="h6 mb-0">First-day report</h2></div>
  <div class="card-body small">
    <p class="text-muted">From stored data only, for <?= (int)$report['firewalls'] ?> firewall(s) of this batch; generated <?= $h($report['generated_at']) ?>.</p>
    <?php foreach ($sections as $key => $label): ?>
      <h3 class="h6 mt-3"><?= $h($label) ?></h3>
      <?php if (!$report[$key]): ?><p class="text-muted mb-1"><?= $key === 'ha' ? 'No firewall in this batch runs CARP.' : 'Nothing to report.' ?></p><?php endif; ?>
      <ul class="mb-1"><?php foreach ($report[$key] as $item): ?><li><span class="status-badge tone-<?= $tone((string)$item['level']) ?>"><?= $h($item['level']) ?></span> <?= isset($item['firewall']) ? $h($item['firewall']) . ': ' : '' ?><?= $h($item['text']) ?></li><?php endforeach; ?></ul>
    <?php endforeach; ?>
  </div>
</div>
        <?php
    }
}
