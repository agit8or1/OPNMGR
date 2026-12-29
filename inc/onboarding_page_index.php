<?php
/**
 * onboarding.php without a batch: the two import forms, the batch list and the blueprints. Called by the page after
 * its permission check. Renders only.
 */

if (!function_exists('ob_view_index')) {
    function ob_view_index(string $csrf, callable $tone): void {
        $blueprints = ob_blueprints_visible();
        $customers = customer_list();
        $unrestricted = scope_customer_ids() === null;
        ob_view_imports($customers, $blueprints, ob_unassigned_firewalls(), $unrestricted, $csrf);
        ob_view_batches(ob_batch_list(), $tone);
        ob_view_blueprints($blueprints, $customers, $unrestricted, $csrf);
    }

    function ob_view_bp_options(array $blueprints): string {
        $o = '<option value="0">None</option>';
        foreach ($blueprints as $b) {
            $o .= '<option value="' . (int)$b['id'] . '">' . htmlspecialchars((string)$b['name'], ENT_QUOTES, 'UTF-8') . '</option>';
        }
        return $o;
    }

    function ob_view_imports(array $customers, array $blueprints, array $unassigned, bool $unrestricted, string $csrf): void {
        $h = fn($s) => htmlspecialchars((string)$s, ENT_QUOTES, 'UTF-8');
        ?>
<datalist id="ob-customers"><?php foreach ($customers as $c): ?><option value="<?= $h($c['name']) ?>"><?php endforeach; ?></datalist>
<div class="row g-3 mb-3">
  <div class="col-lg-6">
    <form method="post" enctype="multipart/form-data" class="card h-100">
      <div class="card-header py-2"><h2 class="h6 mb-0">1. Import a CSV</h2></div>
      <div class="card-body vstack gap-3">
        <input type="hidden" name="csrf" value="<?= $h($csrf) ?>"><input type="hidden" name="action" value="import_csv">
        <p class="small text-muted mb-0">Columns (header row required, any order): <code><?= $h(implode(', ', OB_COLUMNS)) ?></code>. <code>customer</code> and <code>site</code> are required; identify a firewall by <code>firewall_id</code>, <code>hardware_id</code> or <code>hostname</code>. At most <?= OB_CSV_MAX_ROWS ?> rows and <?= OB_CSV_MAX_BYTES / 1024 ?> KB. A file with any password, secret, key or token column is refused: onboarding never takes credentials.</p>
        <div><label class="form-label" for="ob-file">CSV file</label><input class="form-control" type="file" id="ob-file" name="csv" accept=".csv,text/csv"></div>
        <div><label class="form-label" for="ob-text">Or paste the CSV</label><textarea class="form-control font-monospace" id="ob-text" name="csv_text" rows="4" placeholder="customer,site,hostname,timezone"></textarea></div>
        <div><label class="form-label" for="ob-bp1">Blueprint for every row (preview only)</label><select class="form-select" id="ob-bp1" name="blueprint_id"><?= ob_view_bp_options($blueprints) ?></select></div>
      </div>
      <div class="card-footer text-end"><button class="btn btn-primary"><i class="fas fa-magnifying-glass" aria-hidden="true"></i>Validate (dry run)</button></div>
    </form>
  </div>
  <div class="col-lg-6">
    <form method="post" class="card h-100">
      <div class="card-header py-2"><h2 class="h6 mb-0">2. Or pick firewalls that belong to no customer</h2></div>
      <div class="card-body vstack gap-3">
        <input type="hidden" name="csrf" value="<?= $h($csrf) ?>"><input type="hidden" name="action" value="import_inventory">
        <?php if (!$unassigned): ?>
          <p class="text-muted small mb-0"><?= $unrestricted ? 'Every enrolled firewall already belongs to a customer.' : 'Firewalls without a customer are visible only to staff without a customer scope.' ?></p>
        <?php else: ?>
        <div class="table-responsive scroll-y-400" role="region" aria-label="Firewalls without a customer" tabindex="0">
          <table class="table table-sm align-middle mb-0">
            <thead><tr><th scope="col"><input type="checkbox" class="form-check-input" data-select-all aria-label="Select every firewall"></th><th scope="col">Firewall</th><th scope="col">Platform</th><th scope="col">Last check-in</th></tr></thead>
            <tbody>
            <?php foreach ($unassigned as $f): ?>
              <tr><td><input type="checkbox" class="form-check-input" name="firewalls[]" value="<?= (int)$f['id'] ?>" data-select-row aria-label="Onboard <?= $h($f['hostname']) ?>"></td>
                <td class="small"><?= $h($f['hostname']) ?></td><td class="small"><?= $h($f['platform_family'] ?: 'unknown') ?> <?= $h($f['agent_version'] ?: '') ?></td>
                <td class="small text-muted"><?= $h($f['last_checkin'] ?: 'never') ?></td></tr>
            <?php endforeach; ?>
            </tbody>
          </table>
        </div>
        <div class="row g-2">
          <div class="col-sm-6"><label class="form-label" for="ob-cust">Customer</label><input class="form-control" id="ob-cust" name="customer" list="ob-customers" required maxlength="255"></div>
          <div class="col-sm-6"><label class="form-label" for="ob-site">Site</label><input class="form-control" id="ob-site" name="site" required maxlength="255"></div>
          <div class="col-sm-6"><label class="form-label" for="ob-tz">Time zone</label><input class="form-control" id="ob-tz" name="timezone" placeholder="America/New_York" maxlength="64"></div>
          <div class="col-sm-6"><label class="form-label" for="ob-group">Device group (optional)</label><input class="form-control" id="ob-group" name="group" maxlength="100"></div>
          <div class="col-12"><label class="form-label" for="ob-bp2">Blueprint (preview only)</label><select class="form-select" id="ob-bp2" name="blueprint_id"><?= ob_view_bp_options($blueprints) ?></select></div>
        </div>
        <?php endif; ?>
      </div>
      <?php if ($unassigned): ?><div class="card-footer text-end"><button class="btn btn-primary"><i class="fas fa-magnifying-glass" aria-hidden="true"></i>Validate (dry run)</button></div><?php endif; ?>
    </form>
  </div>
</div>
        <?php
    }

    function ob_view_batches(array $batches, callable $tone): void {
        $h = fn($s) => htmlspecialchars((string)$s, ENT_QUOTES, 'UTF-8');
        ?>
<div class="card mb-3">
  <div class="card-header py-2"><h2 class="h6 mb-0">Batches</h2></div>
  <?php if (!$batches): ?>
    <div class="empty-state"><div class="empty-title">No batches yet</div><div>Import a CSV or pick firewalls above.</div></div>
  <?php else: ?>
  <div class="table-responsive" role="region" aria-label="Onboarding batches" tabindex="0">
    <table class="table mb-0">
      <thead><tr><th scope="col">Batch</th><th scope="col">Source</th><th scope="col">Rows</th><th scope="col">Status</th><th scope="col">Created</th></tr></thead>
      <tbody>
      <?php foreach ($batches as $b): $sum = json_decode((string)$b['summary_json'], true) ?: []; ?>
        <tr><td><a href="/onboarding.php?batch=<?= (int)$b['id'] ?>">#<?= (int)$b['id'] ?></a><?= $b['filename'] ? ' <span class="text-muted small">' . $h($b['filename']) . '</span>' : '' ?></td>
          <td><?= $h($b['source']) ?></td>
          <td class="small"><?= (int)$b['row_count'] ?><?php foreach (($sum['by_status'] ?? []) as $st => $n): ?> <span class="status-badge tone-<?= $tone((string)$st) ?>"><?= $h($st) ?> <?= (int)$n ?></span><?php endforeach; ?></td>
          <td><span class="status-badge tone-<?= $tone((string)$b['status']) ?>"><?= $h(str_replace('_', ' ', $b['status'])) ?></span></td>
          <td class="small text-muted"><?= $h($b['created_at']) ?> · <?= $h($b['created_by_username']) ?></td></tr>
      <?php endforeach; ?>
      </tbody>
    </table>
  </div>
  <?php endif; ?>
</div>
        <?php
    }

    function ob_view_blueprints(array $blueprints, array $customers, bool $unrestricted, string $csrf): void {
        $h = fn($s) => htmlspecialchars((string)$s, ENT_QUOTES, 'UTF-8');
        ?>
<div class="card">
  <div class="card-header py-2"><h2 class="h6 mb-0">Customer blueprints</h2></div>
  <div class="card-body">
    <p class="small text-muted">A blueprint describes a customer's standard site: a LAN template with <code>{site_index}</code> (the n-th site of that customer in a batch) and service exceptions whose source may be <code>{site_lan}</code>. Blueprints are shown as previews on a batch and are never pushed to a firewall.</p>
    <?php if ($blueprints): ?>
    <div class="table-responsive mb-3" role="region" aria-label="Blueprints" tabindex="0">
      <table class="table table-sm mb-0">
        <thead><tr><th scope="col">Blueprint</th><th scope="col">Customer</th><th scope="col">Addressing</th><th scope="col">Exceptions</th><th scope="col"><span class="visually-hidden">Actions</span></th></tr></thead>
        <tbody>
        <?php foreach ($blueprints as $b): ?>
          <tr><td><?= $h($b['name']) ?><?= $b['description'] !== '' ? '<div class="small text-muted">' . $h($b['description']) . '</div>' : '' ?></td>
            <td class="small"><?= $b['customer_id'] === null ? 'All customers' : $h(customer_get((int)$b['customer_id'])['name'] ?? '') ?></td>
            <td class="small font-monospace"><?= $h($b['addressing'] ?? '') ?></td>
            <td class="small"><?= count(json_decode((string)$b['exceptions_json'], true) ?: []) ?></td>
            <td class="text-end"><form method="post" class="d-inline" data-confirm="Delete the blueprint <?= $h($b['name']) ?>? Batches keep their rows." data-confirm-danger>
              <input type="hidden" name="csrf" value="<?= $h($csrf) ?>"><input type="hidden" name="action" value="blueprint_delete"><input type="hidden" name="blueprint" value="<?= (int)$b['id'] ?>">
              <button class="icon-button" aria-label="Delete blueprint <?= $h($b['name']) ?>" title="Delete"><i class="fas fa-trash" aria-hidden="true"></i></button></form></td></tr>
        <?php endforeach; ?>
        </tbody>
      </table>
    </div>
    <?php endif; ?>
    <form method="post" class="row g-2">
      <input type="hidden" name="csrf" value="<?= $h($csrf) ?>"><input type="hidden" name="action" value="blueprint_save">
      <div class="col-md-4"><label class="form-label" for="bp-name">Name</label><input class="form-control" id="bp-name" name="name" required maxlength="100"></div>
      <div class="col-md-4"><label class="form-label" for="bp-cust">Customer</label><select class="form-select" id="bp-cust" name="customer_id">
        <?php if ($unrestricted): ?><option value="0">All customers</option><?php endif; ?>
        <?php foreach ($customers as $c): ?><option value="<?= (int)$c['id'] ?>"><?= $h($c['name']) ?></option><?php endforeach; ?></select></div>
      <div class="col-md-4"><label class="form-label" for="bp-addr">LAN template</label><input class="form-control font-monospace" id="bp-addr" name="addressing" placeholder="10.20.{site_index}.0/24" maxlength="100"></div>
      <div class="col-12"><label class="form-label" for="bp-desc">Description</label><input class="form-control" id="bp-desc" name="description" maxlength="255"></div>
      <div class="col-12"><label class="form-label" for="bp-ex">Service exceptions, one per line: name,tcp|udp,port or range,source</label>
        <textarea class="form-control font-monospace" id="bp-ex" name="exceptions" rows="3" placeholder="Phones,udp,5060,{site_lan}"></textarea></div>
      <div class="col-12 text-end"><button class="btn btn-primary"><i class="fas fa-plus" aria-hidden="true"></i>Save blueprint</button></div>
    </form>
  </div>
</div>
        <?php
    }
}
