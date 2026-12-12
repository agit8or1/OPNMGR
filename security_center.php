<?php
/**
 * Security Center > Overview (3.88.0).
 *
 * Shows only what OPNManager actually measures. Anything not collected is listed as "not measured", never as
 * zero: blocked-connection counts, blocked countries and threat categories need firewall telemetry the agents do
 * not send yet, and protection status needs enforcement (IP reputation policies), which is the next increment.
 */
require_once __DIR__ . '/inc/bootstrap.php';
require_once __DIR__ . '/inc/security/feeds.php';
require_permission('security.view');

$h = fn($s) => htmlspecialchars((string)$s, ENT_QUOTES, 'UTF-8');
$ready = true;
try {
    security_feed_sync_builtins();
} catch (Throwable $e) {
    $ready = false;
}

[$w, $wp] = scope_sql('f.customer_id');
$fw = db()->prepare("SELECT COUNT(*) AS total, SUM(f.status = 'online') AS online FROM firewalls f WHERE {$w}");
$fw->execute($wp);
$fleet = $fw->fetch(PDO::FETCH_ASSOC) ?: ['total' => 0, 'online' => 0];

$feeds = [];
$health = ['ok' => 0, 'failing' => 0, 'stale' => 0, 'failed' => 0, 'held' => 0, 'never' => 0, 'disabled' => 0];
$entriesInUse = 0;
if ($ready) {
    $held = array_map('intval', db()->query('SELECT DISTINCT provider_id FROM security_feed_versions WHERE status = "held"')->fetchAll(PDO::FETCH_COLUMN));
    $scoped = scope_customer_ids();
    foreach (db()->query('SELECT p.*, v.entry_count FROM security_feed_providers p
                          LEFT JOIN security_feed_versions v ON v.provider_id = p.id AND v.status = "active" ORDER BY p.name')->fetchAll(PDO::FETCH_ASSOC) as $p) {
        if ($p['customer_id'] !== null && $scoped !== null && !in_array((int)$p['customer_id'], $scoped, true)) {
            continue;
        }
        $hs = security_feed_health($p, $p['entry_count'] !== null ? ['x' => 1] : null, in_array((int)$p['id'], $held, true));
        $health[$hs['state']]++;
        if ((int)$p['enabled'] && $p['entry_count'] !== null) {
            $entriesInUse += (int)$p['entry_count'];
        }
        $p['health'] = $hs;
        $feeds[] = $p;
    }
    $manualBlock = count(security_manual_active('block'));
    $manualAllow = count(security_manual_active('allow'));
    $expiring = db()->query('SELECT COUNT(*) FROM security_manual_entries WHERE revoked_at IS NULL AND expires_at IS NOT NULL
                             AND expires_at > NOW() AND expires_at < NOW() + INTERVAL 7 DAY')->fetchColumn();
    $events = db()->query('SELECT e.*, p.name FROM security_feed_events e JOIN security_feed_providers p ON p.id = e.provider_id
                           WHERE e.kind IN ("failed","rejected","held","rolled_back","activated") ORDER BY e.id DESC LIMIT 8')->fetchAll(PDO::FETCH_ASSOC);
}
$enabledFeeds = $health['ok'] + $health['failing'] + $health['stale'] + $health['failed'] + $health['held'] + $health['never'];
$attention = $health['failing'] + $health['stale'] + $health['failed'] + $health['held'];
$badge = ['ok' => 'success', 'failing' => 'warning', 'stale' => 'warning', 'failed' => 'danger', 'held' => 'info', 'never' => 'secondary', 'disabled' => 'secondary'];

include __DIR__ . '/inc/header.php';
?>
<div class="d-flex align-items-center mb-3 flex-wrap gap-2">
  <h4 class="mb-0 me-3">Security Center</h4>
  <a class="btn btn-sm btn-outline-light" href="/security_lookup.php">IP lookup</a>
  <a class="btn btn-sm btn-outline-light" href="/security_feeds.php">Threat intelligence</a>
</div>
<?php if (!$ready): ?><div class="alert alert-warning">Run <code>scripts/migrate.php</code>: the Security Center tables are missing.</div><?php endif; ?>

<div class="row g-2 mb-3">
  <div class="col-6 col-md-3"><div class="card p-2 h-100"><div class="small text-muted">Firewalls in your scope</div>
    <div class="fs-5 fw-semibold"><?= (int)$fleet['total'] ?></div><div class="small text-muted"><?= (int)$fleet['online'] ?> online</div></div></div>
  <div class="col-6 col-md-3"><div class="card p-2 h-100"><div class="small text-muted">Threat feeds enabled</div>
    <div class="fs-5 fw-semibold"><?= $enabledFeeds ?></div><div class="small <?= $attention ? 'text-warning' : 'text-muted' ?>"><?= $attention ?> need attention</div></div></div>
  <div class="col-6 col-md-3"><div class="card p-2 h-100"><div class="small text-muted">Indicators in active datasets</div>
    <div class="fs-5 fw-semibold"><?= number_format($entriesInUse) ?></div><div class="small text-muted">enabled feeds only</div></div></div>
  <div class="col-6 col-md-3"><div class="card p-2 h-100"><div class="small text-muted">Manual entries</div>
    <div class="fs-5 fw-semibold"><?= (int)($manualBlock ?? 0) ?> block · <?= (int)($manualAllow ?? 0) ?> allow</div>
    <div class="small text-muted"><?= (int)($expiring ?? 0) ?> expire within 7 days</div></div></div>
</div>

<div class="row g-3">
  <div class="col-lg-7">
    <div class="card p-3 h-100">
      <div class="d-flex align-items-center mb-2"><h6 class="mb-0">Threat feed health</h6>
        <a class="small ms-auto" href="/security_feeds.php">Manage</a></div>
      <?php if (!$enabledFeeds): ?>
        <p class="small text-muted mb-0">No feed is enabled. Built-in feeds ship disabled: open <a href="/security_feeds.php">Threat intelligence</a>, check each feed's terms and enable the ones you may use.</p>
      <?php else: ?>
      <table class="table table-sm table-compact small mb-0">
        <thead><tr><th>Feed</th><th>Status</th><th class="text-end">Entries</th><th>Last success</th></tr></thead>
        <tbody>
        <?php foreach ($feeds as $p): if (!(int)$p['enabled']) { continue; } ?>
          <tr><td><a href="/security_feeds.php#feed-<?= (int)$p['id'] ?>"><?= $h($p['name']) ?></a></td>
              <td><span class="badge bg-<?= $badge[$p['health']['state']] ?>"><?= $h($p['health']['label']) ?></span></td>
              <td class="text-end"><?= $p['entry_count'] !== null ? number_format((int)$p['entry_count']) : '<span class="text-muted">none</span>' ?></td>
              <td><?= $p['last_success_at'] ? $h($p['last_success_at']) : '<span class="text-muted">never</span>' ?></td></tr>
        <?php endforeach; ?>
        </tbody>
      </table>
      <?php endif; ?>
    </div>
  </div>
  <div class="col-lg-5">
    <div class="card p-3 h-100">
      <h6>Recent feed events</h6>
      <?php if (empty($events)): ?><p class="small text-muted mb-0">No failures, held updates or rollbacks.</p><?php else: ?>
      <ul class="list-unstyled small mb-0">
        <?php foreach ($events as $e): ?>
        <li class="mb-1"><span class="text-muted"><?= $h($e['at']) ?></span> <strong><?= $h($e['name']) ?></strong>: <?= $h($e['kind']) ?> - <?= $h($e['detail']) ?></li>
        <?php endforeach; ?>
      </ul>
      <?php endif; ?>
    </div>
  </div>
</div>

<div class="card p-3 mt-3">
  <h6>Not measured yet</h6>
  <p class="small text-muted mb-2">These are shown as not measured, not as zero: OPNManager does not have the data.</p>
  <table class="table table-sm small mb-0">
    <tbody>
      <tr><td>Protected / unprotected firewalls</td><td class="text-muted">Needs IP reputation enforcement on firewalls (delivered through policy deployments; next increment).</td></tr>
      <tr><td>Blocked connections, unique blocked IPs, inbound vs outbound, top countries and categories</td><td class="text-muted">The agents do not report firewall-log or pf-table statistics yet.</td></tr>
      <tr><td>Security risk score and exposure findings</td><td class="text-muted">Planned (exposure inventory and explainable risk score).</td></tr>
      <tr><td>Malicious outbound connections</td><td class="text-muted">Needs outbound reputation enforcement with logging, and log telemetry.</td></tr>
    </tbody>
  </table>
</div>
<?php include __DIR__ . '/inc/footer.php'; ?>
