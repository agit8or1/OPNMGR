<?php
/**
 * Security Center > IP lookup (3.88.0): explain an address or network.
 *
 * Which feeds list it (current and earlier versions, confidence, first and last seen), manual block and allow
 * entries, and what enforcement applies. Read-only.
 */
require_once __DIR__ . '/inc/bootstrap.php';
require_once __DIR__ . '/inc/policy/policy.php';
require_once __DIR__ . '/inc/security/reputation.php';
require_once __DIR__ . '/inc/security/geoip.php';
require_permission('security.view');

$h = fn($s) => htmlspecialchars((string)$s, ENT_QUOTES, 'UTF-8');
$q = trim((string)($_GET['q'] ?? ''));
$res = $q !== '' ? security_lookup(mb_substr($q, 0, 64)) : null;

include __DIR__ . '/inc/header.php';
?>
<div class="page-header"><h1>IP lookup</h1>
  <div class="page-actions"><a class="btn btn-secondary" href="/security_feeds.php">Threat feeds</a></div>
  <p class="page-description">Check an address or network against the threat feeds, manual entries and what the firewalls enforce.</p></div>
<?php require __DIR__ . '/inc/security_subnav.php'; ?>
<form method="get" class="d-flex gap-2 mb-3" role="search" aria-label="IP lookup">
  <input class="form-control" name="q" value="<?= $h($q) ?>" placeholder="IP address or CIDR, e.g. 198.51.100.7 or 2001:db8::/48" aria-label="IP address or CIDR" autofocus>
  <button class="btn btn-primary">Explain</button>
</form>

<?php if ($res !== null): ?>
  <?php if (!$res['valid']): ?>
    <div class="alert alert-warning">"<?= $h($q) ?>" is not an IP address or CIDR.</div>
  <?php else: ?>
  <div class="card p-3 mb-3">
    <div class="d-flex flex-wrap gap-3 align-items-baseline">
      <span class="fs-5 font-monospace"><?= $h($res['query']) ?></span>
      <?php if (!$res['special']): ?><?php if (can('security.emergency_block')): ?><a class="btn btn-sm btn-outline-danger ms-2" href="/security_emergency.php?ip=<?= urlencode((string)$res['query']) ?>"><i class="fas fa-ban" aria-hidden="true"></i> Emergency block</a><?php endif; ?><?php endif; ?>
      <?php
        $blockedBy = array_filter($res['feeds'], fn($f) => $f['in_use'] && $f['list_kind'] === 'block');
        $allowed = $res['allow'] || array_filter($res['feeds'], fn($f) => $f['in_use'] && $f['list_kind'] === 'allow');
      ?>
      <?php $cc = !$res['special'] ? security_geo_country_of($res['query']) : null; $geoActive = security_geo_active(); ?>
      <?php if ($geoActive && !$res['special']): ?>
        <span class="small"><?= $cc ? $h((SECURITY_GEO_COUNTRIES[$cc] ?? $cc) . " ({$cc})") : 'no country in the dataset' ?>
          <span class="text-muted">· <a href="https://db-ip.com" target="_blank" rel="noopener noreferrer">IP Geolocation by DB-IP</a></span></span>
      <?php endif; ?>
      <?php if ($res['special']): ?>
        <span class="status-badge tone-neutral">Special-use: <?= $h($res['special']) ?></span>
      <?php elseif ($allowed): ?>
        <span class="status-badge tone-success">On an allow list</span>
      <?php elseif ($blockedBy || $res['manual']): ?>
        <span class="status-badge tone-danger">Listed as malicious</span>
      <?php else: ?>
        <span class="status-badge tone-neutral">Not listed by any enabled feed</span>
      <?php endif; ?>
    </div>
    <?php if ($res['special']): ?><p class="small text-muted mb-0 mt-2">Public reputation feeds never contain special-use ranges: OPNManager refuses such lines.</p><?php endif; ?>
  </div>

  <div class="row g-3">
    <div class="col-lg-8">
      <div class="card p-3 h-100">
        <h2 class="section-title">Feeds</h2>
        <?php if (!$res['feeds']): ?><p class="small text-muted mb-0">No stored feed version contains this address or network.</p><?php else: ?>
        <table class="table table-sm table-compact small mb-0">
          <thead><tr><th scope="col">Feed</th><th scope="col">Matching entries</th><th scope="col">Confidence</th><th scope="col">First seen</th><th scope="col">Last seen</th><th scope="col">In use</th></tr></thead>
          <tbody>
          <?php foreach ($res['feeds'] as $f): ?>
            <tr><td><a href="/security_feeds.php?feed=<?= (int)$f['provider_id'] ?>#feed-<?= (int)$f['provider_id'] ?>"><?= $h($f['name']) ?></a>
                    <div class="text-muted"><?= $h(SECURITY_FEED_CATEGORIES[$f['category']] ?? $f['category']) ?><?= $f['list_kind'] === 'allow' ? ', allow list' : '' ?></div></td>
                <td class="font-monospace"><?= $f['entries'] ? $h(implode(', ', array_slice($f['entries'], 0, 5))) : '<span class="text-muted">not in the active version</span>' ?></td>
                <td><?= $f['confidence'] !== null ? (int)$f['confidence'] . '%' : '<span class="text-muted">not reported</span>' ?><?= $f['threshold'] !== null ? '<div class="text-muted">minimum ' . (int)$f['threshold'] . '%</div>' : '' ?></td>
                <td><?= $h($f['first_seen']) ?></td><td><?= $h($f['last_seen']) ?></td>
                <td><?= $f['in_use'] ? '<span class="status-badge tone-success">yes</span>' : '<span class="status-badge tone-neutral">no</span> <span class="text-muted">' . $h($f['not_in_use_reason']) . '</span>' ?></td></tr>
          <?php endforeach; ?>
          </tbody>
        </table>
        <p class="small text-muted mb-0 mt-2">First and last seen cover the versions OPNManager keeps for each feed, not the provider's whole history.</p>
        <?php endif; ?>
      </div>
    </div>
    <div class="col-lg-4">
      <div class="card p-3 mb-3">
        <h2 class="section-title">Manual entries</h2>
        <?php if (!$res['manual'] && !$res['allow']): ?><p class="small text-muted mb-0">None.</p><?php endif; ?>
        <?php foreach (array_merge($res['manual'], $res['allow']) as $m): ?>
          <div class="small mb-1"><span class="status-badge tone-<?= $m['list_kind'] === 'allow' ? 'success' : 'danger' ?>"><?= $h($m['list_kind']) ?></span>
            <span class="font-monospace"><?= $h($m['value']) ?></span> - <?= $h($m['reason']) ?>
            <div class="text-muted"><?= $m['customer_name'] ? $h($m['customer_name']) : 'All customers' ?>, by <?= $h($m['created_by']) ?>, <?= $m['expires_at'] ? 'expires ' . $h($m['expires_at']) : 'no expiry' ?></div></div>
        <?php endforeach; ?>
        <?php if (can('security.lists')): ?><a class="small" href="/security_feeds.php#manual">Add a manual entry</a><?php endif; ?>
      </div>
      <div class="card p-3">
        <h2 class="section-title">Enforcement</h2>
        <?php if (!$res['enforcement']): ?>
          <p class="small text-muted mb-0">Not evaluated.</p>
        <?php else: ?>
          <?php foreach ($res['enforcement'] as $e): ?><div class="small mb-1"><?= $h($e['text'] ?? '') ?></div><?php endforeach; ?>
        <?php endif; ?>
      </div>
    </div>
  </div>
  <?php endif; ?>
<?php endif; ?>
<?php include __DIR__ . '/inc/footer.php'; ?>
