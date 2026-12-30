<?php
/**
 * Circuits: the WAN circuit inventory of every customer in the caller's scope (roadmap circuits.inventory,
 * docs/CIRCUITS.md). Viewing needs circuit.view; adding a circuit needs circuit.manage and a CSRF token. Each circuit
 * opens its ISP dashboard (circuit.php). Staff with all-customer scope also see provider correlation across customers
 * as anonymised counts only (no customer, site or circuit is named).
 */
require_once __DIR__ . '/inc/bootstrap.php';
require_permission('circuit.view');
require_once __DIR__ . '/inc/circuits/collect.php';

$h = fn($s) => htmlspecialchars((string)$s, ENT_QUOTES, 'UTF-8');
$actor = (string)($_SESSION['username'] ?? 'unknown');
$notice = ''; $noticeType = 'success';

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    require_permission('circuit.manage');
    if (!csrf_verify($_POST['csrf'] ?? '')) {
        http_response_code(400);
        [$notice, $noticeType] = ['Invalid CSRF token. Nothing was changed.', 'danger'];
    } else {
        $r = circuit_save($_POST, null, $actor);
        if ($r['ok']) { header('Location: /circuit.php?id=' . $r['id'] . '&saved=1'); exit; }
        [$notice, $noticeType] = [$r['error'], 'danger'];
    }
}

$customerFilter = (int)($_GET['customer'] ?? 0) ?: null;
$rows = circuit_list($customerFilter);
[$w, $p] = scope_sql('id');
$cs = db()->prepare("SELECT id, name FROM customers WHERE $w ORDER BY name");
$cs->execute($p);
$customers = $cs->fetchAll(PDO::FETCH_ASSOC);
[$w, $p] = scope_sql('customer_id');
$ss = db()->prepare("SELECT id, customer_id, name FROM sites WHERE $w ORDER BY name");
$ss->execute($p);
$sites = $ss->fetchAll(PDO::FETCH_ASSOC);
$anon = [];
if (scope_customer_ids() === null && isset($_GET['correlate'])) {
    $now = time();
    $anon = circuit_correlation_view(null, $now - 30 * 86400, $now, $now);
}
$csrf = csrf_token();
$canManage = can('circuit.manage');

$page_title = 'Circuits';
include __DIR__ . '/inc/header.php';
?>
<div class="page-header"><h1>Circuits</h1>
  <p class="page-description">WAN circuits per customer and site: provider, plan, cost, contract and SLA terms, and the firewall interface that carries
    each one. Open a circuit for its ISP dashboard and dispute reports. Everything shown comes from data this installation already collects.</p></div>
<?php if ($notice): ?><div class="alert alert-<?= $h($noticeType) ?>" role="status"><?= $h($notice) ?></div><?php endif; ?>

<form method="get" class="row g-2 mb-3 align-items-end">
  <div class="col-md-4"><label class="form-label small mb-1" for="ci-filter">Customer</label>
    <select class="form-select form-select-sm" name="customer" id="ci-filter"><option value="">All customers in your scope</option>
    <?php foreach ($customers as $c): ?><option value="<?= (int)$c['id'] ?>"<?= $customerFilter === (int)$c['id'] ? ' selected' : '' ?>><?= $h($c['name']) ?></option><?php endforeach; ?></select></div>
  <div class="col-auto"><button class="btn btn-sm btn-outline-secondary">Filter</button></div>
</form>

<section class="card mb-3" aria-labelledby="ci-list"><div class="card-body pb-0"><h2 class="h5" id="ci-list">Inventory</h2></div>
  <div class="table-responsive"><table class="table mb-0 align-middle">
    <caption class="visually-hidden">Circuits</caption>
    <thead><tr><th scope="col">Circuit</th><th scope="col">Customer / site</th><th scope="col">Provider</th><th scope="col">Plan (Mbps)</th>
      <th scope="col">Cost</th><th scope="col">Contract end</th><th scope="col">SLA</th><th scope="col">Links</th><th scope="col">State</th></tr></thead>
    <tbody>
    <?php if (!$rows): ?><tr><td colspan="9" class="text-muted">No circuits yet.</td></tr><?php endif; ?>
    <?php foreach ($rows as $r): ?>
      <tr><th scope="row"><a href="/circuit.php?id=<?= (int)$r['id'] ?>"><?= $h($r['name']) ?></a></th>
        <td><?= $h($r['customer_name']) ?><?= $r['site_name'] ? ' / ' . $h($r['site_name']) : '' ?></td>
        <td><?= $h($r['provider']) ?></td>
        <td class="text-mono"><?= $h(($r['plan_down_mbps'] ?? '?') . ' / ' . ($r['plan_up_mbps'] ?? '?')) ?></td>
        <td><?= $r['monthly_cost'] !== null ? $h(number_format((float)$r['monthly_cost'], 2) . ' ' . $r['currency']) : '<span class="text-muted">-</span>' ?></td>
        <td><?= $h($r['contract_end'] ?: '-') ?></td>
        <td><?= $r['sla_availability_pct'] !== null ? $h(rtrim(rtrim((string)$r['sla_availability_pct'], '0'), '.') . '%') : '<span class="text-muted">none</span>' ?></td>
        <td><?= (int)$r['links'] ?></td>
        <td><?php if (!(int)$r['is_active']): ?><span class="status-badge tone-neutral">Retired</span>
          <?php elseif ($r['outage_down_since']): ?><span class="status-badge tone-danger">Probable carrier failure</span>
          <?php else: ?><span class="status-badge tone-success">Active</span><?php endif; ?></td></tr>
    <?php endforeach; ?>
    </tbody></table></div>
</section>

<?php if (scope_customer_ids() === null): ?>
<section class="card mb-3" aria-labelledby="ci-anon"><div class="card-body">
  <h2 class="h5" id="ci-anon">Provider correlation across customers</h2>
  <p class="small text-muted">Times in the last 30 days when two or more circuits of the same provider had a probable carrier failure at once, across every
    customer. Anonymised: counts only, no customer, site or circuit is named. Shown to staff with all-customer scope.</p>
  <?php if (!isset($_GET['correlate'])): ?>
    <a class="btn btn-sm btn-outline-secondary" href="/circuits.php?correlate=1">Calculate</a>
  <?php elseif (!$anon): ?><p class="mb-0">No correlated outages.</p>
  <?php else: ?>
  <div class="table-responsive"><table class="table table-sm mb-0"><caption class="visually-hidden">Correlated provider outages</caption>
    <thead><tr><th scope="col">Provider</th><th scope="col">Windows</th><th scope="col">Customers affected</th><th scope="col">Circuits</th><th scope="col">Total time</th></tr></thead>
    <tbody><?php foreach ($anon as $a): ?><tr><td><?= $h($a['provider']) ?></td><td><?= (int)$a['windows'] ?></td><td><?= (int)$a['customers'] ?></td><td><?= (int)$a['circuits'] ?></td>
      <td><?= $h(report_fmt_duration((int)$a['seconds'])) ?></td></tr><?php endforeach; ?></tbody></table></div>
  <?php endif; ?>
</div></section>
<?php endif; ?>

<?php if ($canManage): ?>
<section class="card mb-3" aria-labelledby="ci-add"><div class="card-body">
  <h2 class="h5" id="ci-add">Add a circuit</h2>
  <form method="post" class="row g-2">
    <input type="hidden" name="csrf" value="<?= $h($csrf) ?>">
    <div class="col-md-4"><label class="form-label small mb-1" for="ci-cust">Customer</label>
      <select class="form-select form-select-sm" name="customer_id" id="ci-cust" required><option value="">Choose...</option>
      <?php foreach ($customers as $c): ?><option value="<?= (int)$c['id'] ?>"><?= $h($c['name']) ?></option><?php endforeach; ?></select></div>
    <div class="col-md-4"><label class="form-label small mb-1" for="ci-site">Site (optional, must belong to the customer)</label>
      <select class="form-select form-select-sm" name="site_id" id="ci-site"><option value="">None</option>
      <?php foreach ($sites as $s): ?><option value="<?= (int)$s['id'] ?>"><?= $h($s['name']) ?> (customer #<?= (int)$s['customer_id'] ?>)</option><?php endforeach; ?></select></div>
    <div class="col-md-4"><label class="form-label small mb-1" for="ci-name">Name</label><input class="form-control form-control-sm" name="name" id="ci-name" required maxlength="120"></div>
    <div class="col-md-4"><label class="form-label small mb-1" for="ci-prov">Provider</label><input class="form-control form-control-sm" name="provider" id="ci-prov" required maxlength="120"></div>
    <div class="col-md-4"><label class="form-label small mb-1" for="ci-acct">Account / circuit reference</label><input class="form-control form-control-sm" name="account_ref" id="ci-acct" maxlength="120"></div>
    <div class="col-md-2"><label class="form-label small mb-1" for="ci-down">Plan down (Mbps)</label><input class="form-control form-control-sm" type="number" min="0" name="plan_down_mbps" id="ci-down"></div>
    <div class="col-md-2"><label class="form-label small mb-1" for="ci-up">Plan up (Mbps)</label><input class="form-control form-control-sm" type="number" min="0" name="plan_up_mbps" id="ci-up"></div>
    <div class="col-md-2"><label class="form-label small mb-1" for="ci-sla">SLA availability %</label><input class="form-control form-control-sm" name="sla_availability_pct" id="ci-sla" inputmode="decimal" placeholder="99.9"></div>
    <div class="col-md-2"><label class="form-label small mb-1" for="ci-win">SLA window</label>
      <select class="form-select form-select-sm" name="sla_window" id="ci-win"><option value="month">Month</option><option value="quarter">Quarter</option><option value="year">Year</option></select></div>
    <div class="col-12"><p class="small text-muted mb-0">Cost, contract, contacts, SLA exclusions and the bandwidth test policy are set on the circuit page after it is created.
      Bandwidth tests stay refused until consent and a monthly budget are recorded there.</p></div>
    <div class="col-12"><button class="btn btn-sm btn-primary">Add circuit</button></div>
  </form>
</div></section>
<?php endif; ?>
<?php include __DIR__ . '/inc/footer.php'; ?>
