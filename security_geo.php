<?php
/**
 * Security Center > Geographic Restrictions (3.90.0).
 *
 * The DB-IP country dataset (enable after confirming its CC BY 4.0 terms; downloads run in the scheduled job), and a
 * wizard that saves a geo_restriction policy-template draft: allow only some countries (inbound) or block some
 * countries, optionally per service (ports), with a required business purpose and confirmation. Nothing is assigned
 * or deployed automatically: deployment uses the normal policy pages (approval, lab gating, watchdog, readback).
 */
require_once __DIR__ . '/inc/bootstrap.php';
require_once __DIR__ . '/inc/policy/policy.php';
require_once __DIR__ . '/inc/security/geoip.php';

$action = (string)($_POST['action'] ?? '');
$need = match ($action) {
    '' => 'security.view',
    'save_template' => 'template.manage',
    default => 'security.feeds',
};
require_permission($need);

$actor = (string)($_SESSION['username'] ?? 'unknown');
$h = fn($s) => htmlspecialchars((string)$s, ENT_QUOTES, 'UTF-8');
$notice = null;
$noticeType = 'info';
$savedTemplate = 0;
try {
    security_feed_sync_builtins();
} catch (Throwable $e) {
}
$p = security_geo_provider();

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    if (!csrf_verify($_POST['csrf'] ?? '')) {
        [$notice, $noticeType] = ['Invalid CSRF token.', 'danger'];
    } elseif (!$p) {
        [$notice, $noticeType] = ['Run scripts/migrate.php first.', 'danger'];
    } else {
        switch ($action) {
            case 'enable':
                if (empty($_POST['license_ack'])) {
                    [$notice, $noticeType] = ['Confirm the licence terms first.', 'danger'];
                    break;
                }
                db()->prepare('UPDATE security_feed_providers SET enabled = 1, next_refresh_at = NOW(), license_acknowledged_by = COALESCE(license_acknowledged_by, ?),
                               license_acknowledged_at = COALESCE(license_acknowledged_at, NOW()) WHERE id = ?')->execute([$actor, (int)$p['id']]);
                audit_log('security.geo.enabled', ['object_type' => 'security_feed', 'object_id' => (int)$p['id'], 'message' => 'Geolocation dataset enabled (CC BY 4.0 terms confirmed)']);
                [$notice, $noticeType] = ['Enabled. The scheduled job downloads the dataset within 15 minutes (about 30 MB).', 'success'];
                break;
            case 'disable':
                db()->prepare('UPDATE security_feed_providers SET enabled = 0 WHERE id = ?')->execute([(int)$p['id']]);
                audit_log('security.geo.disabled', ['object_type' => 'security_feed', 'object_id' => (int)$p['id'], 'message' => 'Geolocation dataset disabled (the active dataset stays in use)']);
                [$notice, $noticeType] = ['Disabled: no further downloads. The active dataset stays in use until restrictions are removed.', 'success'];
                break;
            case 'queue_refresh':
                db()->prepare('UPDATE security_feed_providers SET next_refresh_at = NOW() WHERE id = ?')->execute([(int)$p['id']]);
                [$notice, $noticeType] = ['A download is queued for the next scheduled run (within 15 minutes).', 'success'];
                break;
            case 'activate':
                $r = security_geo_activate((int)($_POST['dataset_id'] ?? 0), $actor);
                [$notice, $noticeType] = $r['ok'] ? ['Dataset activated.', 'success'] : [ucfirst($r['error']), 'danger'];
                break;
            case 'save_template':
                $r = security_geo_save_template($_POST, $actor);
                if ($r['ok']) {
                    $savedTemplate = (int)$r['template_id'];
                    [$notice, $noticeType] = ['Template draft saved. Next: open the template, publish, assign it to the firewalls or customer that need it, then plan and approve.', 'success'];
                } else {
                    [$notice, $noticeType] = [ucfirst($r['error']), 'danger'];
                }
                break;
        }
        $p = security_geo_provider();
    }
}

$active = security_geo_active();
$datasets = db()->query('SELECT id, version, status, ranges, ipv4_ranges, ipv6_ranges, unresolved, source_month, reason, fetched_at, activated_by
                         FROM security_geo_datasets ORDER BY version DESC')->fetchAll(PDO::FETCH_ASSOC);
$present = $active ? (json_decode((string)$active['countries'], true) ?: []) : [];
$deployments = array_values(array_filter(security_rep_deployments('geo_restriction'), fn($d) => scope_can_firewall($d['firewall_id'])));
$csrf = csrf_token();
$hid = fn(string $a) => '<input type="hidden" name="csrf" value="' . $h($csrf) . '"><input type="hidden" name="action" value="' . $h($a) . '">';

include __DIR__ . '/inc/header.php';
?>
<div class="page-header"><h1>Geographic Restrictions</h1>
  <div class="page-actions"><a class="btn btn-secondary" href="/security_lookup.php">IP lookup</a></div>
  <p class="page-description">GeoIP is supplemental protection. It never replaces authentication or access control.</p></div>
<?php require __DIR__ . '/inc/security_subnav.php'; ?>
<?php if ($notice !== null): ?><div class="alert alert-<?= $h($noticeType) ?>"><?= $h($notice) ?>
  <?php if ($savedTemplate): ?> <a class="alert-link" href="/policy_template.php?id=<?= $savedTemplate ?>">Open the template</a><?php endif; ?></div><?php endif; ?>

<div class="row g-3">
  <div class="col-lg-7">
    <div class="card p-3 h-100">
      <h2 class="section-title">New restriction</h2>
      <?php if (!$active): ?><div class="alert alert-warning small py-2">No country dataset is active yet. Enable it on the right; plans are refused until it has downloaded.</div><?php endif; ?>
      <form method="post" class="vstack gap-2 small">
        <?= $hid('save_template') ?>
        <fieldset <?= can('template.manage') ? '' : 'disabled' ?>>
        <div class="fw-semibold">Who may connect</div>
        <div class="d-flex flex-wrap gap-3">
          <?php foreach (SECURITY_GEO_PRESETS as $k => $pr): ?>
          <div class="form-check"><input class="form-check-input" type="radio" name="preset" value="<?= $k ?>" id="pr-<?= $k ?>" <?= $k === (isset(SECURITY_GEO_PRESETS[$_GET['preset'] ?? '']) ? $_GET['preset'] : 'us') ? 'checked' : '' ?>>
            <label class="form-check-label" for="pr-<?= $k ?>"><?= $h($pr['label']) ?></label></div>
          <?php endforeach; ?>
        </div>
        <label class="form-label mb-0" for="countries">Countries (for "selected" and "custom"; Ctrl/Cmd-click for several)</label>
        <select class="form-select form-select-sm" id="countries" name="countries[]" multiple size="6">
          <?php $preCc = array_flip(array_map('strtoupper', array_filter((array)($_GET['countries'] ?? []), 'is_string')));   // prefill (3.113.1) ?>
          <?php foreach (SECURITY_GEO_COUNTRIES as $cc => $cn): ?><option value="<?= $cc ?>" <?= isset($preCc[$cc]) ? 'selected' : '' ?>><?= $h($cn) ?> (<?= $cc ?>)<?= isset($present[$cc]) ? '' : ' - not in dataset' ?></option><?php endforeach; ?>
        </select>
        <div class="row g-2">
          <div class="col-md-6"><label class="form-label mb-0" for="ports">Limit to services (ports, optional)</label>
            <input class="form-control form-control-sm" id="ports" name="ports" placeholder="e.g. 443, 3389, 1194" value="<?= $h((string)($_GET['ports'] ?? '')) ?>">
            <div class="text-muted">Empty = every inbound connection on the interfaces below.</div></div>
          <div class="col-md-6"><label class="form-label mb-0" for="ifs">Interfaces</label>
            <input class="form-control form-control-sm" id="ifs" name="interfaces" value="wan"></div>
          <div class="col-md-6"><label class="form-label mb-0" for="dests">Protected address or system</label>
            <input class="form-control form-control-sm" id="dests" name="destinations" placeholder="everything on the interface" value="<?= $h((string)($_GET['destinations'] ?? '')) ?>">
            <div class="text-muted">The public address or internal server the restriction protects (for example 10.0.0.20). Empty: all.</div></div>
          <div class="col-md-6"><label class="form-label mb-0" for="trusted">Always allow these networks</label>
            <input class="form-control form-control-sm" id="trusted" name="trusted_networks" placeholder="none">
            <div class="text-muted">Sources never blocked by this restriction, for example a partner's office (203.0.113.0/24).</div></div>
          <div class="col-12"><div class="form-check"><input class="form-check-input" type="checkbox" name="vpn_only" value="1" id="vpnonly" <?= !empty($_GET['vpn_only']) ? 'checked' : '' ?>>
            <label class="form-check-label" for="vpnonly">Reachable over VPN only: block this service from every internet source (any country), except the networks allowed above</label></div>
            <div class="form-text">Needs the service's port. Countries are not used in this mode.</div></div>
          <div class="col-md-6"><label class="form-label mb-0" for="svc">Service name (one restriction per service)</label>
            <input class="form-control form-control-sm" id="svc" name="service_key" value="<?= $h(preg_replace('/[^a-z0-9_]/', '', strtolower((string)($_GET['service_key'] ?? 'main'))) ?: 'main') ?>" maxlength="40"></div>
          <div class="col-md-6"><label class="form-label mb-0" for="dir">Direction (custom block lists only)</label>
            <select class="form-select form-select-sm" id="dir" name="direction"><option value="inbound">Inbound</option><option value="outbound">Outbound</option></select></div>
          <div class="col-md-12"><label class="form-label mb-0" for="purpose">Business purpose (required)</label>
            <input class="form-control form-control-sm" id="purpose" name="purpose" maxlength="200" placeholder="e.g. Remote desktop is used by staff in the US only" required></div>
          <div class="col-md-6"><label class="form-label mb-0" for="owner">Owner</label>
            <input class="form-control form-control-sm" id="owner" name="owner" maxlength="100"></div>
          <div class="col-md-6"><label class="form-label mb-0" for="rev">Review date</label>
            <input class="form-control form-control-sm" type="date" id="rev" name="review_date"></div>
        </div>
        <div class="form-check"><input class="form-check-input" type="checkbox" name="monitor" value="1" id="mon"><label class="form-check-label" for="mon">Monitor only (install the list, block nothing)</label></div>
        <div class="form-check"><input class="form-check-input" type="checkbox" name="log" value="1" id="lg" checked><label class="form-check-label" for="lg">Log blocked connections</label></div>
        <div class="form-check"><input class="form-check-input" type="checkbox" name="confirm_business" value="1" id="cb" required>
          <label class="form-check-label" for="cb">I confirmed with the customer that legitimate users, suppliers and services only connect from these countries (travel, cloud providers, VPN exits)</label></div>
        <button class="btn btn-primary btn-sm">Save as template draft</button>
        </fieldset>
      </form>
      <div class="small text-muted mt-2">
        <strong>Addresses without a country.</strong> An allow list ("only these countries") blocks public addresses the dataset cannot place, and never blocks private, link-local or other special-use ranges (an upstream router keeps working). A block list leaves unplaced addresses alone.
        The manager's and the firewall's own addresses and manual allow entries are never blocked. Rules are added at the top of the rule set, before NAT port-forward rules on the same interface; existing rules are not changed.
      </div>
    </div>
  </div>
  <div class="col-lg-5">
    <div class="card p-3 mb-3">
      <h2 class="section-title">Country dataset</h2>
      <?php if (!$p): ?><p class="small text-muted mb-0">Run <code>scripts/migrate.php</code>.</p><?php else: ?>
      <p class="small mb-1"><?= $h($p['name']) ?>: <?= $h($p['description']) ?></p>
      <p class="small mb-2">Licence: <a href="<?= $h($p['license_url']) ?>" target="_blank" rel="noopener noreferrer"><?= $h($p['license_name']) ?></a>. <a href="https://db-ip.com" target="_blank" rel="noopener noreferrer">IP Geolocation by DB-IP</a>.</p>
      <?php if ($active): ?>
        <div class="small">Active: version <?= (int)$active['version'] ?> (<?= $h($active['source_month']) ?>), <?= number_format((int)$active['ranges']) ?> ranges
          (<?= number_format((int)$active['ipv4_ranges']) ?> IPv4, <?= number_format((int)$active['ipv6_ranges']) ?> IPv6), <?= count($present) ?> countries,
          <?= number_format((int)$active['unresolved']) ?> ranges without a country.</div>
      <?php else: ?><div class="small text-muted">Not downloaded.</div><?php endif; ?>
      <div class="small text-muted mb-2">Status: <?= (int)$p['enabled'] ? 'enabled' : 'disabled' ?><?= $p['last_success_at'] ? ', last success ' . $h($p['last_success_at']) : '' ?><?= $p['last_error'] ? '<span class="text-danger"> - ' . $h($p['last_error']) . '</span>' : '' ?></div>
      <?php if (can('security.feeds')): ?>
        <?php if (!(int)$p['enabled']): ?>
        <form method="post" class="small"><?= $hid('enable') ?>
          <div class="form-check"><input class="form-check-input" type="checkbox" name="license_ack" value="1" id="gack"><label class="form-check-label" for="gack">We will credit DB-IP as the CC BY 4.0 licence requires</label></div>
          <button class="btn btn-sm btn-primary mt-1">Enable downloads</button></form>
        <?php else: ?>
        <div class="d-flex gap-2"><form method="post"><?= $hid('queue_refresh') ?><button class="btn btn-sm btn-outline-light">Download now</button></form>
          <form method="post"><?= $hid('disable') ?><button class="btn btn-sm btn-outline-light">Disable</button></form></div>
        <?php endif; ?>
      <?php endif; ?>
      <?php if ($datasets): ?>
      <table class="table table-sm table-compact small mt-2 mb-0"><thead><tr><th scope="col">#</th><th scope="col">Month</th><th scope="col">Status</th><th scope="col" class="text-end">Ranges</th><th scope="col"><span class="visually-hidden">Actions</span></th></tr></thead><tbody>
        <?php foreach ($datasets as $d): ?>
        <tr><td><?= $h($d['version']) ?></td><td><?= $h($d['source_month']) ?></td><td><?= $h($d['status']) ?><?= $d['reason'] ? '<div class="text-muted">' . $h($d['reason']) . '</div>' : '' ?></td>
            <td class="text-end"><?= number_format((int)$d['ranges']) ?></td>
            <td><?php if (can('security.feeds') && $d['status'] !== 'active'): ?><form method="post"><?= $hid('activate') ?><input type="hidden" name="dataset_id" value="<?= (int)$d['id'] ?>">
              <button class="btn btn-link btn-sm p-0"><?= $d['status'] === 'held' ? 'Approve' : 'Roll back' ?></button></form><?php endif; ?></td></tr>
        <?php endforeach; ?>
      </tbody></table>
      <?php endif; ?>
      <?php endif; ?>
    </div>
    <div class="card p-3">
      <h2 class="section-title">Deployed restrictions</h2>
      <?php if (!$deployments): ?><p class="small text-muted mb-0">None.</p><?php else: ?>
      <table class="table table-sm table-compact small mb-0"><thead><tr><th scope="col">Firewall</th><th scope="col">Restriction</th><th scope="col">List fetched</th></tr></thead><tbody>
        <?php foreach ($deployments as $d): $c = $d['component']; ?>
        <tr><td><?= $h($d['hostname']) ?><div class="text-muted"><?= $h($d['template_name']) ?></div></td>
            <td><?= ($c['mode'] ?? 'allow') === 'allow' ? 'Only ' : 'Block ' ?><?= $h(implode(', ', (array)($c['countries'] ?? []))) ?><?= !empty($c['ports']) ? ' on ' . $h(implode(', ', $c['ports'])) : '' ?><?= !empty($c['monitor']) ? ' (monitor)' : '' ?>
              <div class="text-muted"><?= $h($c['purpose'] ?? '') ?><?= !empty($c['review_date']) ? ' · review ' . $h($c['review_date']) : '' ?></div></td>
            <td><?= $d['fetched_at'] ? $h($d['fetched_at']) : '<span class="text-warning">not yet</span>' ?></td></tr>
        <?php endforeach; ?>
      </tbody></table>
      <?php endif; ?>
    </div>
  </div>
</div>
<?php include __DIR__ . '/inc/footer.php'; ?>
