<?php
/**
 * Security Center > IP Reputation (3.89.0; simplified in 3.104.2).
 *
 * One form: choose feeds, choose firewalls (or a customer), choose the direction, confirm the feeds' terms once, and
 * "Plan protection". That enables any selected feed that was off (security.feeds), saves and publishes the template,
 * assigns it and plans the deployment (security_rep_protect()), then opens the plan to review and approve. Nothing
 * reaches a firewall before approval. Before 3.104.2 feeds that were off showed as greyed boxes, enabling them meant
 * a second table with its own confirmations, and the result was only a template draft to publish, assign and plan by
 * hand on other pages.
 */
require_once __DIR__ . '/inc/bootstrap.php';
require_once __DIR__ . '/inc/policy/policy.php';
require_once __DIR__ . '/inc/security/reputation.php';
require_once __DIR__ . '/inc/security/feeds.php';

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

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    if (!csrf_verify($_POST['csrf'] ?? '')) {
        [$notice, $noticeType] = ['Invalid CSRF token.', 'danger'];
    } else {
        switch ($action) {
            case 'protect':
                $r = security_rep_protect($_POST, $actor);
                if ($r['ok']) {
                    header('Location: /policy_deploy.php?id=' . $r['deployment_id']);
                    exit;
                }
                [$notice, $noticeType] = [$r['error'], 'danger'];
                break;
            case 'withdraw_redistribution':
                $r = security_rep_confirm_redistribution((int)($_POST['id'] ?? 0), false, $actor);
                [$notice, $noticeType] = $r['ok'] ? ['Permission withdrawn: the feed is no longer served to firewalls.', 'success'] : [ucfirst($r['error']), 'danger'];
                break;
        }
    }
}

$all = db()->query('SELECT p.*, v.entry_count FROM security_feed_providers p LEFT JOIN security_feed_versions v ON v.id = p.current_version_id
                    WHERE p.list_kind = "block" AND (p.data_types LIKE "%ipv4%" OR p.data_types LIKE "%ipv6%") ORDER BY p.risk = "high" DESC, p.name')
    ->fetchAll(PDO::FETCH_ASSOC);
$scoped = scope_customer_ids();
$feeds = array_values(array_filter($all, fn($p) => $p['customer_id'] === null || $scoped === null || in_array((int)$p['customer_id'], $scoped, true)));
$canFeeds = can('security.feeds');
$canPlan = can('template.manage');
foreach ($feeds as &$p) {
    $p['st'] = security_rep_feed_state($p);
    // Off feeds can be selected by those who may turn them on; others see them as unavailable.
    $p['selectable'] = $p['st']['state'] === 'ready' || ($p['st']['state'] === 'enable' && $canFeeds);
    $p['recommended'] = $p['risk'] === 'high' && in_array($p['category'], ['reputation', 'c2', 'botnet'], true);
}
unset($p);
$deployments = array_values(array_filter(security_rep_deployments(), fn($d) => scope_can_firewall($d['firewall_id'])));
[$sw, $sp] = scope_sql('c.id');
$cq = db()->prepare("SELECT c.id, c.name FROM customers c WHERE {$sw} ORDER BY c.name");
$cq->execute($sp);
$customers = $cq->fetchAll(PDO::FETCH_ASSOC);
[$fw_w, $fw_p] = scope_sql('f.customer_id');
$fq = db()->prepare("SELECT f.id, f.hostname, c.name AS customer_name FROM firewalls f LEFT JOIN customers c ON c.id = f.customer_id WHERE {$fw_w} ORDER BY c.name, f.hostname");
$fq->execute($fw_p);
$firewalls = $fq->fetchAll(PDO::FETCH_ASSOC);
$protected = array_flip(array_map(fn($d) => (int)$d['firewall_id'], $deployments));
$pre = (int)($_GET['firewall'] ?? 0);
$csrf = csrf_token();
$catName = fn($c) => SECURITY_FEED_CATEGORIES[$c] ?? $c;

$page_title = 'IP reputation';
include __DIR__ . '/inc/header.php';
?>
<div class="page-header"><h1>IP reputation</h1>
  <div class="page-actions"><a class="btn btn-secondary" href="/security_feeds.php">Manage feeds</a><a class="btn btn-secondary" href="/security_lookup.php">IP lookup</a></div>
  <p class="page-description">Block traffic from addresses known for attacks, malware and abuse. Choose feeds and firewalls; OPNManager prepares a plan
    that you review and approve before anything changes on a firewall.</p></div>
<?php require __DIR__ . '/inc/security_subnav.php'; ?>
<?php if ($notice !== null): ?><div class="alert alert-<?= $h($noticeType) ?>" role="alert"><?= $h($notice) ?></div><?php endif; ?>

<div class="row g-3">
  <div class="col-lg-7">
    <form method="post" class="card card-body vstack gap-3" aria-labelledby="protect-title">
      <h2 class="section-title mb-0" id="protect-title">Protect firewalls</h2>
      <input type="hidden" name="csrf" value="<?= $h($csrf) ?>"><input type="hidden" name="action" value="protect">
      <fieldset <?= $canPlan ? '' : 'disabled' ?> class="vstack gap-3">
      <?php if (!$canPlan): ?><p class="small text-muted mb-0">Planning protection needs the template management permission.</p><?php endif; ?>

      <div><div class="form-label fw-semibold">1. Feeds</div>
        <?php if (!$feeds): ?><p class="text-muted small mb-0">No IP block-list feed exists.</p><?php endif; ?>
        <div class="vstack gap-1">
        <?php foreach ($feeds as $p): $st = $p['st']; ?>
          <div class="form-check">
            <input class="form-check-input feed-box" type="checkbox" name="feeds[]" value="<?= $h($p['slug']) ?>" id="f-<?= (int)$p['id'] ?>" data-state="<?= $h($st['state']) ?>"
                   <?= $p['selectable'] ? '' : 'disabled' ?> <?= $p['selectable'] && $p['recommended'] ? 'checked' : '' ?>>
            <label class="form-check-label small" for="f-<?= (int)$p['id'] ?>"><span class="fw-medium"><?= $h($p['name']) ?></span>
              <span class="text-muted"><?= $h($catName($p['category'])) ?></span>
              <?= $p['recommended'] ? '<span class="status-badge tone-info">recommended</span>' : '' ?>
              <?php if ($st['state'] === 'ready'): ?><span class="text-muted">· <?= $p['entry_count'] !== null ? number_format((int)$p['entry_count']) . ' addresses' : 'downloading' ?></span>
              <?php elseif ($st['state'] === 'enable'): ?><span class="text-muted">· <?= $canFeeds ? 'turned on when you plan' : 'off (an administrator can turn it on)' ?></span>
              <?php else: ?><span class="text-muted">· <?= $h($st['reason']) ?><?= $st['state'] === 'key' ? ' <a href="/security_feeds.php">add it</a>' : '' ?></span><?php endif; ?>
              <?php if (!empty($p['license_url'])): ?><a class="small" href="<?= $h($p['license_url']) ?>" target="_blank" rel="noopener">terms</a><?php endif; ?>
            </label>
          </div>
        <?php endforeach; ?>
        </div>
        <div class="form-check mt-1"><input class="form-check-input" type="checkbox" name="include_manual" value="1" id="incm" checked>
          <label class="form-check-label small" for="incm">Also block the manual block entries (global and the firewall's customer)</label></div>
      </div>

      <div><div class="form-label fw-semibold">2. Firewalls</div>
        <div class="row g-2">
          <div class="col-md-6"><label class="form-label small mb-1" for="rp-fws">Firewalls</label>
            <select class="form-select form-select-sm" id="rp-fws" name="firewall_ids[]" multiple size="5">
              <?php foreach ($firewalls as $f): ?><option value="<?= (int)$f['id'] ?>" <?= $pre === (int)$f['id'] ? 'selected' : '' ?>><?= $h(($f['customer_name'] ? $f['customer_name'] . ' / ' : '') . $f['hostname']) ?><?= isset($protected[(int)$f['id']]) ? ' (protected)' : '' ?></option><?php endforeach; ?>
            </select><div class="form-text">Ctrl/Cmd-click for several.</div></div>
          <div class="col-md-6"><label class="form-label small mb-1" for="rp-cust">or every firewall of a customer</label>
            <select class="form-select form-select-sm" id="rp-cust" name="customer_id"><option value="0">-</option>
              <?php foreach ($customers as $c): ?><option value="<?= (int)$c['id'] ?>"><?= $h($c['name']) ?></option><?php endforeach; ?></select></div>
        </div></div>

      <div><div class="form-label fw-semibold">3. What to block</div>
        <div class="d-flex flex-wrap gap-3 small">
          <?php foreach (['inbound' => 'Connections from these addresses', 'outbound' => 'Connections to them', 'both' => 'Both'] as $k => $label): ?>
          <div class="form-check"><input class="form-check-input" type="radio" name="direction" value="<?= $k ?>" id="dir-<?= $k ?>" <?= $k === 'inbound' ? 'checked' : '' ?>>
            <label class="form-check-label" for="dir-<?= $k ?>"><?= $label ?></label></div>
          <?php endforeach; ?>
        </div>
        <div class="form-check small"><input class="form-check-input" type="checkbox" name="mode" value="monitor" id="mode-mon">
          <label class="form-check-label" for="mode-mon">Monitor only: install the list, block nothing yet</label></div></div>

      <div class="form-check small" id="terms-row"><input class="form-check-input" type="checkbox" name="terms_ack" value="1" id="terms">
        <label class="form-check-label" for="terms">The terms of the feeds I selected allow our use and serving them to our firewalls (each feed's terms are linked above).
          Needed only for feeds that are not on yet.</label></div>

      <details class="small"><summary>Advanced</summary>
        <div class="row g-2 mt-1">
          <div class="col-md-6"><label class="form-label mb-0" for="wan">Internet-facing interfaces (inbound)</label>
            <input class="form-control form-control-sm" id="wan" name="wan_interfaces" value="wan"><div class="text-muted">Interface keys, comma separated (wan, opt1 ...)</div></div>
          <div class="col-md-6"><label class="form-label mb-0" for="lan">Internal interfaces (outbound)</label>
            <input class="form-control form-control-sm" id="lan" name="lan_interfaces" value="lan"></div>
          <div class="col-md-4"><label class="form-label mb-0" for="upd">Firewall refreshes the list every</label>
            <select class="form-select form-select-sm" id="upd" name="update_hours"><option value="1">1 hour</option><option value="6" selected>6 hours</option><option value="24">24 hours</option></select></div>
          <div class="col-md-4"><label class="form-label mb-0" for="an">Alias name</label>
            <input class="form-control form-control-sm" id="an" name="alias_name" value="OPNMGR_REPUTATION" maxlength="31"></div>
          <div class="col-md-6"><label class="form-label mb-0" for="mc">Minimum confidence</label>
            <select class="form-select form-select-sm" id="mc" name="min_confidence">
              <?php foreach (['0' => 'Any (all entries)', '25' => '25%', '50' => '50%', '75' => '75%', '90' => '90%', '100' => '100%'] as $v => $l): ?>
              <option value="<?= $v ?>"><?= $h($l) ?></option><?php endforeach; ?></select>
            <div class="text-muted">Only for feeds that score their entries (for example AbuseIPDB); unscored entries are always kept.</div></div>
          <div class="col-md-6"><label class="form-label mb-0" for="pn">Protect only these destinations</label>
            <input class="form-control form-control-sm" id="pn" name="protect_networks" placeholder="everything">
            <div class="text-muted">Inbound blocking only to these internal addresses or networks (for example 10.0.0.20, 10.0.5.0/24). Empty: all.</div></div>
          <div class="col-md-6"><label class="form-label mb-0" for="pp">Protect only these services</label>
            <input class="form-control form-control-sm" id="pp" name="ports" placeholder="all ports">
            <div class="text-muted">Ports or ranges, for example 443, 3389, 8000-8100. Empty: all traffic.</div></div>
          <div class="col-md-6"><label class="form-label mb-0" for="pr">Protocol for those services</label>
            <select class="form-select form-select-sm" id="pr" name="protocol"><option value="tcp/udp">TCP and UDP</option><option value="tcp">TCP</option><option value="udp">UDP</option></select></div>
          <div class="col-md-4"><label class="form-label mb-0" for="tn">Template</label>
            <input class="form-control form-control-sm" id="tn" name="template_name" value="Security Center: IP reputation" maxlength="128"></div>
          <div class="col-12"><div class="form-check"><input class="form-check-input" type="checkbox" name="log" value="1" id="lg" checked>
            <label class="form-check-label" for="lg">Log blocked connections</label></div></div>
        </div>
      </details>

      <div><button class="btn btn-primary"><i class="fas fa-shield-halved" aria-hidden="true"></i> Plan protection</button>
        <span class="small text-muted ms-2">Opens the plan: the exact changes for each firewall, then approve and apply.</span></div>
      </fieldset>
    </form>
  </div>

  <div class="col-lg-5 vstack gap-3">
    <section class="card card-body" aria-labelledby="dep-title">
      <h2 class="section-title" id="dep-title">Protected firewalls</h2>
      <?php if (!$deployments): ?><p class="small text-muted mb-0">None yet.</p><?php else: ?>
      <table class="table table-sm small mb-0">
        <thead><tr><th scope="col">Firewall</th><th scope="col">Mode</th><th scope="col">List fetched</th><th scope="col" class="text-end">Addresses</th></tr></thead>
        <tbody>
        <?php foreach ($deployments as $d): ?>
          <tr><td><a href="/firewall_details.php?id=<?= (int)$d['firewall_id'] ?>"><?= $h($d['hostname']) ?></a><div class="text-muted"><?= $h($d['target_status']) ?></div></td>
              <td><?= ($d['component']['mode'] ?? 'block') === 'monitor' ? 'monitor' : $h($d['component']['direction'] ?? 'inbound') ?></td>
              <td><?= $d['fetched_at'] ? $h($d['fetched_at']) : '<span class="text-warning">not yet</span>' ?></td>
              <td class="text-end"><?= $d['entry_count'] !== null ? number_format($d['entry_count']) : '-' ?></td></tr>
        <?php endforeach; ?>
        </tbody>
      </table>
      <p class="small text-muted mb-0 mt-2">"List fetched" is when the firewall last downloaded its list from OPNManager.</p>
      <?php endif; ?>
    </section>
    <section class="card card-body small" aria-labelledby="how-title">
      <h2 class="section-title" id="how-title">What gets put on the firewall</h2>
      <p class="mb-2">One address list (alias) the firewall downloads from OPNManager: the selected feeds' current data plus manual block entries, minus
        allow entries, never including OPNManager's or the firewall's own addresses; and block rules at the top of the rule set. Existing rules are not changed.</p>
      <p class="mb-0 text-muted">Every change is planned against the firewall's latest backup, approved, applied with an automatic rollback timer and read back.
        Feed downloads, terms and API keys are managed under <a href="/security_feeds.php">Manage feeds</a>.</p>
      <?php
      $confirmed = array_filter($feeds, fn($p) => !empty($p['redistribution_confirmed_at']));
      if ($confirmed && $canFeeds): ?>
      <details class="mt-2"><summary>Feeds you confirmed may be served to firewalls (<?= count($confirmed) ?>)</summary>
        <ul class="list-unstyled mt-1 mb-0">
        <?php foreach ($confirmed as $p): ?>
          <li class="d-flex align-items-center gap-2"><?= $h($p['name']) ?> <span class="text-muted">by <?= $h($p['redistribution_confirmed_by']) ?></span>
            <form method="post" class="ms-auto"><input type="hidden" name="csrf" value="<?= $h($csrf) ?>"><input type="hidden" name="action" value="withdraw_redistribution"><input type="hidden" name="id" value="<?= (int)$p['id'] ?>">
              <button class="btn btn-link btn-sm p-0">Withdraw</button></form></li>
        <?php endforeach; ?></ul></details>
      <?php endif; ?>
    </section>
  </div>
</div>
<script nonce="<?= htmlspecialchars(csp_nonce()) ?>">
// The terms confirmation only matters when a selected feed is not on yet.
(function () {
  var row = document.getElementById('terms-row');
  function upd() { row.hidden = !document.querySelector('.feed-box[data-state="enable"]:checked'); }
  document.querySelectorAll('.feed-box').forEach(function (b) { b.addEventListener('change', upd); });
  upd();
})();
</script>
<?php include __DIR__ . '/inc/footer.php'; ?>
