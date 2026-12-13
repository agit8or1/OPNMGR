<?php
/**
 * Security Center > IP Reputation (3.89.0).
 *
 * Simple switches that build a policy template with an ip_reputation component (a URL-table alias the firewall
 * refreshes from OPNManager, plus block rules). Deployment uses the normal policy pages: publish, assign, plan,
 * approve, lab-gated apply with watchdog and readback. Also shows where it is deployed, whether each firewall has
 * fetched its list, and which feeds can be delivered.
 */
require_once __DIR__ . '/inc/bootstrap.php';
require_once __DIR__ . '/inc/policy/policy.php';
require_once __DIR__ . '/inc/security/reputation.php';

$action = (string)($_POST['action'] ?? '');
$need = match ($action) {
    '' => 'security.view',
    'confirm_redistribution', 'withdraw_redistribution' => 'security.feeds',
    default => 'template.manage',
};
require_permission($need);

$actor = (string)($_SESSION['username'] ?? 'unknown');
$h = fn($s) => htmlspecialchars((string)$s, ENT_QUOTES, 'UTF-8');
$notice = null;
$noticeType = 'info';
$savedTemplate = 0;

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    if (!csrf_verify($_POST['csrf'] ?? '')) {
        [$notice, $noticeType] = ['Invalid CSRF token.', 'danger'];
    } else {
        switch ($action) {
            case 'save_template':
                $r = security_rep_save_template($_POST, $actor);
                if ($r['ok']) {
                    $savedTemplate = (int)$r['template_id'];
                    [$notice, $noticeType] = ['Template draft saved. Next: open the template, publish the revision, assign it, then plan and approve the deployment.', 'success'];
                } else {
                    [$notice, $noticeType] = [ucfirst($r['error']), 'danger'];
                }
                break;
            case 'confirm_redistribution':
            case 'withdraw_redistribution':
                if ($action === 'confirm_redistribution' && empty($_POST['ack'])) {
                    [$notice, $noticeType] = ['Tick the confirmation first.', 'danger'];
                    break;
                }
                $r = security_rep_confirm_redistribution((int)($_POST['id'] ?? 0), $action === 'confirm_redistribution', $actor);
                [$notice, $noticeType] = $r['ok'] ? ['Saved.', 'success'] : [ucfirst($r['error']), 'danger'];
                break;
            case 'enable_feed':
                // 3.100.2: a feed whose delivery is permitted but which is switched off could only be enabled on the
                // Threat intelligence page, so its box here stayed greyed with no way forward. Same rules as there:
                // security.feeds, and the terms acknowledgement on first enable. Other settings are kept as they are.
                if (!can('security.feeds')) {
                    [$notice, $noticeType] = ['Your role does not permit managing threat feeds.', 'danger'];
                    break;
                }
                require_once __DIR__ . '/inc/security/feeds.php';
                $fp = security_feed_get((int)($_POST['id'] ?? 0));
                if (!$fp) {
                    [$notice, $noticeType] = ['Unknown feed.', 'danger'];
                    break;
                }
                $r = security_feed_update_settings((int)$fp['id'], ['enabled' => 1, 'license_ack' => !empty($_POST['license_ack']),
                    'refresh_minutes' => $fp['refresh_minutes'], 'confidence_threshold' => $fp['confidence_threshold'] ?? '',
                    'max_change_pct' => $fp['max_change_pct'], 'stale_after_hours' => $fp['stale_after_hours'],
                    'stale_action' => $fp['stale_action'], 'max_entries' => $fp['max_entries']], $actor);
                [$notice, $noticeType] = $r['ok'] ? ["{$fp['name']} enabled. OPNManager downloads it at the next refresh; it can then be selected above.", 'success']
                                                  : [ucfirst($r['error']), 'danger'];
                break;
        }
    }
}

$feeds = db()->query('SELECT * FROM security_feed_providers WHERE list_kind = "block" AND (data_types LIKE "%ipv4%" OR data_types LIKE "%ipv6%") ORDER BY risk = "high" DESC, name')
    ->fetchAll(PDO::FETCH_ASSOC);
$scoped = scope_customer_ids();
$feeds = array_values(array_filter($feeds, fn($p) => $p['customer_id'] === null || $scoped === null || in_array((int)$p['customer_id'], $scoped, true)));
$recommended = security_rep_recommended();
$deployments = array_values(array_filter(security_rep_deployments(), fn($d) => scope_can_firewall($d['firewall_id'])));
$tpl = db()->query('SELECT t.id, t.name FROM policy_templates t WHERE t.name = "Security Center: IP reputation"')->fetch(PDO::FETCH_ASSOC) ?: null;
$csrf = csrf_token();

include __DIR__ . '/inc/header.php';
?>
<div class="d-flex align-items-center mb-3 flex-wrap gap-2">
  <h4 class="mb-0 me-3">IP Reputation</h4>
  <a class="btn btn-sm btn-outline-light" href="/security_center.php">Overview</a>
  <a class="btn btn-sm btn-outline-light" href="/security_feeds.php">Threat intelligence</a>
  <a class="btn btn-sm btn-outline-light" href="/security_lookup.php">IP lookup</a>
</div>
<?php if ($notice !== null): ?><div class="alert alert-<?= $h($noticeType) ?>"><?= $h($notice) ?>
  <?php if ($savedTemplate): ?> <a class="alert-link" href="/policy_template.php?id=<?= $savedTemplate ?>">Open the template</a><?php endif; ?></div><?php endif; ?>
<div class="alert alert-secondary small">
  Blocking is applied through policy templates, so every change is planned against the firewall's latest backup, needs an
  administrator's approval, runs with an automatic rollback timer and is read back afterwards. Writing to firewalls is
  limited to lab-listed firewalls (<code>policy_apply_lab_firewall_ids</code>) until the capability has passed platform
  acceptance tests; elsewhere plans are previews.
</div>

<div class="row g-3">
  <div class="col-lg-7">
    <div class="card p-3 h-100">
      <h6>Configure</h6>
      <?php if (!can('template.manage')): ?><p class="small text-muted">Changing the configuration needs the template management permission.</p><?php endif; ?>
      <form method="post" class="vstack gap-2 small">
        <input type="hidden" name="csrf" value="<?= $h($csrf) ?>"><input type="hidden" name="action" value="save_template">
        <fieldset <?= can('template.manage') ? '' : 'disabled' ?>>
        <div class="fw-semibold">Protection</div>
        <div class="d-flex flex-wrap gap-3">
          <?php foreach (['inbound' => 'Block known malicious sources (inbound)', 'outbound' => 'Block known malicious destinations (outbound)', 'both' => 'Both directions'] as $k => $label): ?>
          <div class="form-check"><input class="form-check-input" type="radio" name="direction" value="<?= $k ?>" id="dir-<?= $k ?>" <?= $k === 'inbound' ? 'checked' : '' ?>>
            <label class="form-check-label" for="dir-<?= $k ?>"><?= $label ?></label></div>
          <?php endforeach; ?>
        </div>
        <div class="form-check"><input class="form-check-input" type="checkbox" name="mode" value="monitor" id="mode-mon">
          <label class="form-check-label" for="mode-mon">Monitor only: install the list, block nothing</label></div>
        <div class="fw-semibold mt-1">Feeds</div>
        <?php if (!$feeds): ?><p class="text-muted mb-0">No IP block-list feed exists.</p><?php endif; ?>
        <?php foreach ($feeds as $p): $d = security_rep_delivery_allowed($p); ?>
        <div class="form-check">
          <input class="form-check-input" type="checkbox" name="feeds[]" value="<?= $h($p['slug']) ?>" id="f-<?= (int)$p['id'] ?>"
                 <?= $d['ok'] ? '' : 'disabled' ?> <?= $d['ok'] && in_array($p['slug'], $recommended, true) ? 'checked' : '' ?>>
          <label class="form-check-label" for="f-<?= (int)$p['id'] ?>"><?= $h($p['name']) ?>
            <span class="text-muted">(<?= $h(SECURITY_FEED_CATEGORIES[$p['category']] ?? $p['category']) ?>)</span>
            <?= in_array($p['slug'], $recommended, true) ? '<span class="badge bg-info">recommended</span>' : '' ?>
            <?= $d['ok'] ? '' : '<div class="text-muted">Not available: ' . $h($d['reason']) . ($d['reason'] === 'it is disabled' ? ' (enable it under Feed delivery)' : '') . '</div>' ?></label>
        </div>
        <?php endforeach; ?>
        <div class="form-check"><input class="form-check-input" type="checkbox" name="include_manual" value="1" id="incm" checked>
          <label class="form-check-label" for="incm">Include manual block entries (global and the firewall's customer)</label></div>
        <details class="mt-1"><summary>Advanced</summary>
          <div class="row g-2 mt-1">
            <div class="col-md-6"><label class="form-label mb-0" for="wan">Internet-facing interfaces (inbound)</label>
              <input class="form-control form-control-sm" id="wan" name="wan_interfaces" value="wan"><div class="text-muted">Interface keys, comma separated (wan, opt1 ...)</div></div>
            <div class="col-md-6"><label class="form-label mb-0" for="lan">Internal interfaces (outbound)</label>
              <input class="form-control form-control-sm" id="lan" name="lan_interfaces" value="lan"></div>
            <div class="col-md-4"><label class="form-label mb-0" for="upd">Firewall refreshes the list every</label>
              <select class="form-select form-select-sm" id="upd" name="update_hours"><option value="1">1 hour</option><option value="6" selected>6 hours</option><option value="24">24 hours</option></select>
              <div class="text-muted">pfSense refreshes daily at most.</div></div>
            <div class="col-md-4"><label class="form-label mb-0" for="an">Alias name</label>
              <input class="form-control form-control-sm" id="an" name="alias_name" value="OPNMGR_REPUTATION" maxlength="31"></div>
            <div class="col-md-4"><label class="form-label mb-0" for="tn">Template</label>
              <input class="form-control form-control-sm" id="tn" name="template_name" value="Security Center: IP reputation" maxlength="128"></div>
            <div class="col-12"><div class="form-check"><input class="form-check-input" type="checkbox" name="log" value="1" id="lg" checked>
              <label class="form-check-label" for="lg">Log blocked connections</label></div></div>
          </div>
        </details>
        <button class="btn btn-primary btn-sm mt-2">Save as template draft</button>
        </fieldset>
      </form>
      <?php if ($tpl): ?><div class="small mt-2">Existing template: <a href="/policy_template.php?id=<?= (int)$tpl['id'] ?>"><?= $h($tpl['name']) ?></a> (publish, assign and deploy there).</div><?php endif; ?>
      <p class="small text-muted mt-2 mb-0">What is enforced: one URL-table alias that the firewall downloads from OPNManager (the selected feeds' current datasets plus manual block entries, minus allow entries, never including the manager's or the firewall's own addresses), and block rules at the top of the rule set. Existing rules are not changed.</p>
    </div>
  </div>
  <div class="col-lg-5">
    <div class="card p-3 mb-3">
      <h6>Deployed to</h6>
      <?php if (!$deployments): ?><p class="small text-muted mb-0">No firewall runs an IP reputation component.</p><?php else: ?>
      <table class="table table-sm table-compact small mb-0">
        <thead><tr><th>Firewall</th><th>Mode</th><th>List fetched</th><th class="text-end">Entries</th></tr></thead>
        <tbody>
        <?php foreach ($deployments as $d): ?>
          <tr><td><a href="/firewall_details.php?id=<?= (int)$d['firewall_id'] ?>"><?= $h($d['hostname']) ?></a><div class="text-muted"><?= $h($d['template_name']) ?> · <?= $h($d['target_status']) ?></div></td>
              <td><?= ($d['component']['mode'] ?? 'block') === 'monitor' ? 'monitor' : $h($d['component']['direction'] ?? 'inbound') ?></td>
              <td><?= $d['fetched_at'] ? $h($d['fetched_at']) : '<span class="text-warning">not yet</span>' ?></td>
              <td class="text-end"><?= $d['entry_count'] !== null ? number_format($d['entry_count']) : '-' ?></td></tr>
        <?php endforeach; ?>
        </tbody>
      </table>
      <p class="small text-muted mb-0 mt-2">"List fetched" is recorded when the firewall downloads its list. It shows the data reached the firewall; blocked-connection counts need log telemetry, which is not built.</p>
      <?php endif; ?>
    </div>
    <div class="card p-3">
      <h6>Feed delivery</h6>
      <p class="small text-muted">A feed is delivered to firewalls through OPNManager only when its terms allow re-serving it, it is a custom or customer-specific feed, or an administrator confirms redistribution for it.</p>
      <table class="table table-sm table-compact small mb-0">
        <tbody>
        <?php foreach ($feeds as $p): $d = security_rep_delivery_allowed($p); ?>
          <tr><td><?= $h($p['name']) ?></td>
              <?php $permitted = $p['redistribution'] === 'allowed' || !(int)$p['builtin'] || $p['customer_id'] !== null || !empty($p['redistribution_confirmed_at']); ?>
              <td><?= $d['ok'] ? '<span class="badge bg-success">deliverable</span>'
                      : ($permitted && !(int)$p['enabled'] ? '<span class="badge bg-warning text-dark">permitted, feed off</span>' : '<span class="badge bg-secondary">not deliverable</span>') ?>
                <?php if ($p['redistribution_confirmed_at']): ?><div class="text-muted">confirmed by <?= $h($p['redistribution_confirmed_by']) ?></div><?php endif; ?></td>
              <td class="text-end">
                <?php if ($permitted && !(int)$p['enabled'] && can('security.feeds')): ?>
                  <form method="post" class="d-flex gap-1 align-items-center justify-content-end mb-1"><input type="hidden" name="csrf" value="<?= $h($csrf) ?>"><input type="hidden" name="action" value="enable_feed"><input type="hidden" name="id" value="<?= (int)$p['id'] ?>">
                    <?php if (!$p['license_acknowledged_at']): ?>
                    <input class="form-check-input" type="checkbox" name="license_ack" value="1" id="la-<?= (int)$p['id'] ?>" required>
                    <label class="small" for="la-<?= (int)$p['id'] ?>">Its terms permit our use</label>
                    <?php endif; ?>
                    <button class="btn btn-sm btn-primary py-0">Enable</button></form>
                <?php endif; ?>
                <?php if (can('security.feeds') && (int)$p['builtin'] && $p['redistribution'] !== 'allowed' && $p['customer_id'] === null): ?>
                  <?php if ($p['redistribution_confirmed_at']): ?>
                  <form method="post"><input type="hidden" name="csrf" value="<?= $h($csrf) ?>"><input type="hidden" name="action" value="withdraw_redistribution"><input type="hidden" name="id" value="<?= (int)$p['id'] ?>">
                    <button class="btn btn-link btn-sm p-0">Withdraw</button></form>
                  <?php else: ?>
                  <form method="post" class="d-flex gap-1 align-items-center justify-content-end"><input type="hidden" name="csrf" value="<?= $h($csrf) ?>"><input type="hidden" name="action" value="confirm_redistribution"><input type="hidden" name="id" value="<?= (int)$p['id'] ?>">
                    <input class="form-check-input" type="checkbox" name="ack" value="1" id="rd-<?= (int)$p['id'] ?>" title="We have permission to serve this feed to our managed firewalls">
                    <label class="visually-hidden" for="rd-<?= (int)$p['id'] ?>">We have permission to serve this feed to our managed firewalls</label>
                    <button class="btn btn-link btn-sm p-0">Confirm permission</button></form>
                  <?php endif; ?>
                <?php endif; ?>
              </td></tr>
        <?php endforeach; ?>
        </tbody>
      </table>
    </div>
  </div>
</div>
<?php include __DIR__ . '/inc/footer.php'; ?>
