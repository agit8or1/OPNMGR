<?php
/**
 * Security Center > Threat feeds (3.88.0; simplified in 3.104.2: one status column, terms in plain words, Turn on / Turn off
 * per feed with the terms in the confirmation, technical settings under each feed's Settings, manual entries and custom
 * feeds folded away).
 *
 * Feed providers with health, licensing, refresh schedule, quota, version history (approve a held update, roll back
 * to an earlier dataset), Test connection, manual refresh, API keys, custom feeds, and the manual block / allow
 * lists. Nothing on this page changes a firewall.
 */
require_once __DIR__ . '/inc/bootstrap.php';
require_once __DIR__ . '/inc/security/feeds.php';
require_once __DIR__ . '/inc/health.php';   // timeAgo() for "updated ... ago" (3.104.3)

$action = (string)($_POST['action'] ?? '');
$need = match ($action) {
    '' => 'security.view',
    'credential' => 'security.feed_credentials',
    'manual_add', 'manual_revoke' => 'security.lists',
    default => 'security.feeds',
};
require_permission($need);

$actor = (string)($_SESSION['username'] ?? 'unknown');
$h = fn($s) => htmlspecialchars((string)$s, ENT_QUOTES, 'UTF-8');
$notice = null;
$noticeType = 'info';
$open = (int)($_GET['feed'] ?? 0);

try {
    security_feed_sync_builtins();
} catch (Throwable $e) {
    $notice = 'Run scripts/migrate.php: the Security Center tables are missing.';
    $noticeType = 'warning';
}

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    if (!csrf_verify($_POST['csrf'] ?? '')) {
        [$notice, $noticeType] = ['Invalid CSRF token.', 'danger'];
    } else {
        $id = (int)($_POST['id'] ?? 0);
        $open = $id;
        $res = ['ok' => false, 'error' => 'unknown action'];
        $msg = '';
        switch ($action) {
            case 'settings':
                $res = security_feed_update_settings($id, $_POST, $actor);
                $msg = $res['message'] ?? 'Feed settings saved.';
                break;
            case 'refresh':
                $r = security_feed_refresh($id, $actor, true);
                $res = ['ok' => in_array($r['outcome'], ['updated', 'unchanged', 'not_modified', 'held', 'queued'], true), 'error' => $r['detail']];
                $msg = ucfirst(str_replace('_', ' ', $r['outcome'])) . ': ' . $r['detail'];
                audit_log('security.feed.refresh', ['object_type' => 'security_feed', 'object_id' => $id, 'success' => $res['ok'], 'message' => $msg]);
                break;
            case 'test':
                $r = security_feed_test($id, $actor);
                $res = ['ok' => $r['ok'], 'error' => 'Test failed: ' . $r['detail']];
                $msg = 'Test passed: ' . $r['detail'];
                break;
            case 'activate':
                $res = security_feed_activate_version((int)($_POST['version_id'] ?? 0), $actor);
                $msg = ucfirst($res['detail'] ?? '');
                break;
            case 'reject':
                $res = security_feed_reject_version((int)($_POST['version_id'] ?? 0), $actor);
                $msg = 'Held update rejected; the active dataset is unchanged.';
                break;
            case 'custom_save':
                $res = security_feed_save_custom($_POST, $actor, $id > 0 ? $id : null);
                $open = (int)($res['id'] ?? 0);
                $msg = 'Custom feed saved. It is disabled until you enable it.';
                break;
            case 'credential':
                $res = security_feed_set_credential($id, (string)($_POST['secret'] ?? ''), $actor);
                $msg = trim((string)($_POST['secret'] ?? '')) === '' ? 'API key removed.' : 'API key stored (encrypted).';
                break;
            case 'confirm_redistribution':
            case 'withdraw_redistribution':
                // Serving a built-in feed to firewalls when its published terms do not clearly allow it: an administrator
                // confirms it for that one feed (for example with a commercial licence). Moved here from the IP reputation
                // page in 3.104.2.
                require_once __DIR__ . '/inc/security/reputation.php';
                if ($action === 'confirm_redistribution' && empty($_POST['ack'])) { $res = ['ok' => false, 'error' => 'tick the confirmation first']; break; }
                $res = security_rep_confirm_redistribution($id, $action === 'confirm_redistribution', $actor);
                $msg = $action === 'confirm_redistribution' ? 'Recorded: this feed may be served to your firewalls.' : 'Withdrawn: this feed is no longer served to firewalls.';
                break;
            case 'toggle':
                // 3.104.2: one button per feed. Turning on confirms the terms (shown in the confirmation dialog) the first
                // time; the feed's other settings stay as they are.
                $fp = security_feed_get($id);
                if (!$fp) { $res = ['ok' => false, 'error' => 'unknown feed']; break; }
                $on = !empty($_POST['on']);
                $res = security_feed_update_settings($id, ['enabled' => $on ? 1 : 0, 'license_ack' => $on && !empty($_POST['license_ack']),
                    'refresh_minutes' => $fp['refresh_minutes'], 'confidence_threshold' => $fp['confidence_threshold'] ?? '', 'max_change_pct' => $fp['max_change_pct'],
                    'stale_after_hours' => $fp['stale_after_hours'], 'stale_action' => $fp['stale_action'], 'max_entries' => $fp['max_entries']], $actor);
                $msg = $res['message'] ?? ($on ? "{$fp['name']} is on. Its first download runs within a few minutes." : "{$fp['name']} is off. Firewalls keep its last list until their protection is changed.");
                break;
            case 'manual_add':
                $cust = (int)($_POST['customer_id'] ?? 0) ?: null;
                $res = security_manual_add((string)($_POST['list_kind'] ?? 'block'), (string)($_POST['value'] ?? ''), (string)($_POST['reason'] ?? ''),
                    $cust, (string)($_POST['ticket'] ?? ''), (string)($_POST['expires_at'] ?? ''), $actor);
                $msg = 'Added ' . ($res['value'] ?? '') . '. Manual entries are used by enforcement once IP reputation policies are deployed.';
                break;
            case 'manual_revoke':
                $res = security_manual_revoke($id, $actor);
                $msg = 'Entry removed.';
                break;
        }
        [$notice, $noticeType] = $res['ok'] ? [$msg, 'success'] : [ucfirst((string)($res['error'] ?? 'failed')), 'danger'];
    }
}

$scoped = scope_customer_ids();
$providers = [];
foreach (db()->query('SELECT p.*, c.name AS customer_name FROM security_feed_providers p LEFT JOIN customers c ON c.id = p.customer_id
                      ORDER BY p.builtin DESC, p.name')->fetchAll(PDO::FETCH_ASSOC) as $p) {
    if ($p['customer_id'] !== null && $scoped !== null && !in_array((int)$p['customer_id'], $scoped, true)) {
        continue;
    }
    $vs = db()->prepare('SELECT id, version, status, entry_count, ipv4_count, ipv6_count, added_count, removed_count, rejected_count, rejected_sample,
                                reason, fetched_at, activated_at, activated_by FROM security_feed_versions WHERE provider_id = ? ORDER BY version DESC');
    $vs->execute([(int)$p['id']]);
    $p['versions'] = $vs->fetchAll(PDO::FETCH_ASSOC);
    $active = null;
    $held = false;
    foreach ($p['versions'] as $v) {
        $active ??= $v['status'] === 'active' ? $v : null;
        $held = $held || $v['status'] === 'held';
    }
    if (!$active && ($geo = security_feed_geo_version($p)) !== null) {
        // The country dataset's versions live in security_geo_datasets (managed on Geographic Restrictions).
        [$active, $held] = [$geo['active'], $held || $geo['held']];
    }
    $p['active'] = $active;
    $p['health'] = security_feed_health($p, $active, $held);
    $ev = db()->prepare('SELECT at, kind, detail, actor FROM security_feed_events WHERE provider_id = ? ORDER BY id DESC LIMIT 8');
    $ev->execute([(int)$p['id']]);
    $p['events'] = $ev->fetchAll(PDO::FETCH_ASSOC);
    $providers[] = $p;
}
[$cw, $cp] = scope_sql('id');
$cs = db()->prepare("SELECT id, name FROM customers WHERE is_active = 1 AND {$cw} ORDER BY name");
$cs->execute($cp);
$customers = $cs->fetchAll(PDO::FETCH_KEY_PAIR);
$manual = security_manual_active();
$badge = ['ok' => 'success', 'failing' => 'warning', 'stale' => 'warning', 'failed' => 'danger', 'held' => 'info', 'never' => 'secondary', 'disabled' => 'secondary'];
$termBadge = ['allowed' => 'success', 'not_allowed' => 'danger', 'unclear' => 'warning', 'own_terms' => 'info'];
$termText = ['allowed' => 'allowed', 'not_allowed' => 'not allowed', 'unclear' => 'unclear', 'own_terms' => 'per account terms'];
$csrf = csrf_token();
$hid = fn(string $act, int $id = 0) => '<input type="hidden" name="csrf" value="' . $h($csrf) . '"><input type="hidden" name="action" value="' . $h($act) . '"><input type="hidden" name="id" value="' . $id . '">';

include __DIR__ . '/inc/header.php';
?>
<div class="page-header"><h1>Threat feeds</h1>
  <div class="page-actions"><a class="btn btn-primary" href="/security_reputation.php"><i class="fas fa-shield-halved" aria-hidden="true"></i> Protect firewalls</a>
    <a class="btn btn-secondary" href="/security_lookup.php">IP lookup</a></div>
  <p class="page-description">Lists of malicious addresses that OPNManager downloads and checks. Turn on the ones you want, then use
    <a href="/security_reputation.php">Protect firewalls</a> to block them. Nothing on this page changes a firewall.</p></div>
<?php require __DIR__ . '/inc/security_subnav.php'; ?>
<link rel="stylesheet" href="/assets/css/pages/security_feeds.css?v=<?= rawurlencode(APP_VERSION) ?>">
<?php if ($notice !== null): ?><div class="alert alert-<?= $h($noticeType) ?>"><?= $h($notice) ?></div><?php endif; ?>

<?php
$plainTerms = function (array $p): array {
    if ($p['redistribution'] === 'not_allowed') { return ['Not for serving to firewalls', 'danger']; }
    if ($p['commercial_use'] === 'own_terms' || $p['redistribution'] === 'own_terms') { return ["Your account's terms", 'info']; }
    if ($p['commercial_use'] === 'allowed' && $p['redistribution'] === 'allowed') { return ['Free to use and serve', 'success']; }
    return ['Check the terms first', 'warning'];
};
?>
<div class="card mb-3">
  <div class="table-responsive"><table class="table mb-0 align-middle">
    <thead><tr><th scope="col">Feed</th><th scope="col">What it lists</th><th scope="col">Status</th><th scope="col">Terms</th><th scope="col"><span class="visually-hidden">Actions</span></th></tr></thead>
    <tbody>
    <?php foreach ($providers as $p): $pid = (int)$p['id']; [$tText, $tTone] = $plainTerms($p); $needsKey = $p['auth_type'] !== 'none' && empty($p['credential_enc']);
          $st = $p['health']['state']; ?>
      <tr id="feed-<?= $pid ?>">
        <td><span class="fw-medium"><?= $h($p['name']) ?></span><?= $p['customer_name'] ? ' <span class="status-badge tone-neutral">' . $h($p['customer_name']) . '</span>' : '' ?>
            <?= $p['list_kind'] === 'allow' ? ' <span class="status-badge tone-success">allow list</span>' : '' ?><?= (int)$p['builtin'] ? '' : ' <span class="status-badge tone-neutral">custom</span>' ?>
            <?php if ($p['description']): ?><div class="small text-muted text-truncate feed-desc" title="<?= $h($p['description']) ?>"><?= $h($p['description']) ?></div><?php endif; ?></td>
        <td class="small"><?= $h(SECURITY_FEED_CATEGORIES[$p['category']] ?? $p['category']) ?></td>
        <td class="small"><?php if (!(int)$p['enabled']): ?><span class="text-muted">Off</span>
            <?php else: ?><span class="status-badge tone-<?= ['ok' => 'success', 'failing' => 'warning', 'stale' => 'warning', 'failed' => 'danger', 'held' => 'info'][$st] ?? 'neutral' ?>"><?= $h($st === 'ok' ? 'On' : $p['health']['label']) ?></span>
              <?= $p['active'] ? number_format((int)$p['active']['entry_count']) . ' ' . (in_array('geo', explode(',', (string)$p['data_types']), true) ? 'ranges' : 'addresses') : '' ?>
              <?= $p['last_success_at'] ? '<div class="text-muted">updated ' . $h(strip_tags(timeAgo($p['last_success_at']))) . '</div>' : '' ?>
              <?= $p['last_error'] ? '<div class="text-danger text-truncate feed-error" title="' . $h($p['last_error']) . '">' . $h($p['last_error']) . '</div>' : '' ?><?php endif; ?></td>
        <td class="small"><span class="status-badge tone-<?= $tTone ?>"><?= $h($tText) ?></span>
            <?php if ($p['license_url']): ?><a class="d-block" href="<?= $h($p['license_url']) ?>" target="_blank" rel="noopener noreferrer">terms</a><?php endif; ?></td>
        <td class="text-end text-nowrap">
          <?php if (can('security.feeds')): ?>
            <?php if ($needsKey && !(int)$p['enabled']): ?>
              <button class="btn btn-sm btn-secondary" type="button" data-bs-toggle="collapse" data-bs-target="#d-<?= $pid ?>">Add API key</button>
            <?php elseif ((int)$p['enabled']): ?>
              <form method="post" class="d-inline" data-confirm="Turn off <?= $h($p['name']) ?>? OPNManager stops downloading it; firewalls keep its last list until their protection is changed." data-confirm-label="Turn off"><?= $hid('toggle', $pid) ?>
                <button class="btn btn-sm btn-secondary">Turn off</button></form>
            <?php else: ?>
              <form method="post" class="d-inline" data-confirm="Turn on <?= $h($p['name']) ?>?&#10;&#10;Terms: <?= $h($tText) ?><?= $p['license_name'] ? ' (' . $h($p['license_name']) . ')' : '' ?>.<?= $p['attribution'] ? ' ' . $h($p['attribution']) : '' ?>&#10;&#10;By turning it on you confirm these terms allow your use." data-confirm-label="Turn on">
                <?= $hid('toggle', $pid) ?><input type="hidden" name="on" value="1"><input type="hidden" name="license_ack" value="1">
                <button class="btn btn-sm btn-primary">Turn on</button></form>
            <?php endif; ?>
          <?php endif; ?>
          <button class="btn btn-sm btn-link" type="button" data-bs-toggle="collapse" data-bs-target="#d-<?= $pid ?>" aria-expanded="<?= $open === $pid ? 'true' : 'false' ?>">Settings</button></td>
      </tr>
      <tr class="collapse<?= $open === $pid ? ' show' : '' ?>" id="d-<?= $pid ?>"><td colspan="5" class="small">
        <div class="row g-3 py-2">
          <div class="col-lg-4">
            <p class="mb-1"><?= $h($p['description']) ?></p>
            <dl class="row mb-1">
              <dt class="col-5">Source</dt><dd class="col-7 text-break"><code><?= $h($p['source_url']) ?></code></dd>
              <dt class="col-5">Format</dt><dd class="col-7"><?= $h(SECURITY_FEED_FORMATS[$p['format']] ?? $p['format']) ?></dd>
              <dt class="col-5">Licence</dt><dd class="col-7"><?= $p['license_url'] ? '<a href="' . $h($p['license_url']) . '" target="_blank" rel="noopener noreferrer">' . $h($p['license_name']) . '</a>' : $h($p['license_name']) ?></dd>
              <?php if ($p['attribution']): ?><dt class="col-5">Conditions</dt><dd class="col-7"><?= $h($p['attribution']) ?></dd><?php endif; ?>
              <?php if ($p['auth_type'] !== 'none'): ?><dt class="col-5">API key</dt><dd class="col-7"><?= $p['credential_enc'] ? 'stored (encrypted)' : '<span class="text-warning">not set</span>' ?></dd><?php endif; ?>
              <?php if ($p['quota_limit'] !== null || $p['quota_remaining'] !== null): ?><dt class="col-5">API quota</dt><dd class="col-7"><?= (int)$p['quota_remaining'] ?> of <?= (int)$p['quota_limit'] ?> left<?= $p['quota_reset_at'] ? ', resets ' . $h($p['quota_reset_at']) : '' ?></dd><?php endif; ?>
              <?php if ($p['license_acknowledged_at']): ?><dt class="col-5">Terms confirmed</dt><dd class="col-7"><?= $h($p['license_acknowledged_by']) ?>, <?= $h($p['license_acknowledged_at']) ?></dd><?php endif; ?>
            </dl>
            <p class="text-muted mb-0">The terms shown were taken from the provider's pages; they are not legal advice.</p>
          </div>
          <div class="col-lg-4">
            <?php if (can('security.feeds')): ?>
            <form method="post" class="vstack gap-1">
              <?= $hid('settings', $pid) ?>
              <div class="form-check"><input class="form-check-input" type="checkbox" name="enabled" value="1" id="en-<?= $pid ?>" <?= (int)$p['enabled'] ? 'checked' : '' ?>>
                <label class="form-check-label" for="en-<?= $pid ?>">Enabled (download on schedule)</label></div>
              <?php if (!$p['license_acknowledged_at']): ?>
              <div class="form-check"><input class="form-check-input" type="checkbox" name="license_ack" value="1" id="ack-<?= $pid ?>">
                <label class="form-check-label" for="ack-<?= $pid ?>">I have checked that this feed's terms permit our use</label></div>
              <?php endif; ?>
              <div class="row g-1">
                <div class="col-6"><label class="form-label mb-0" for="rf-<?= $pid ?>">Refresh (minutes, min <?= (int)$p['min_refresh_minutes'] ?>)</label>
                  <input class="form-control form-control-sm" type="number" id="rf-<?= $pid ?>" name="refresh_minutes" min="<?= (int)$p['min_refresh_minutes'] ?>" value="<?= (int)$p['refresh_minutes'] ?>"></div>
                <div class="col-6"><label class="form-label mb-0" for="ct-<?= $pid ?>">Confidence minimum</label>
                  <input class="form-control form-control-sm" type="number" id="ct-<?= $pid ?>" name="confidence_threshold" min="0" max="100" value="<?= $h($p['confidence_threshold'] ?? '') ?>" placeholder="<?= $p['format'] === 'abuseipdb_json' ? 'provider default' : 'not reported' ?>" <?= $p['format'] === 'abuseipdb_json' ? '' : 'disabled' ?>></div>
                <div class="col-6"><label class="form-label mb-0" for="mc-<?= $pid ?>">Hold if change exceeds (%)</label>
                  <input class="form-control form-control-sm" type="number" id="mc-<?= $pid ?>" name="max_change_pct" min="5" max="100" value="<?= (int)$p['max_change_pct'] ?>"></div>
                <div class="col-6"><label class="form-label mb-0" for="me-<?= $pid ?>">Maximum entries</label>
                  <input class="form-control form-control-sm" type="number" id="me-<?= $pid ?>" name="max_entries" min="10" value="<?= (int)$p['max_entries'] ?>"></div>
                <div class="col-6"><label class="form-label mb-0" for="sa-<?= $pid ?>">Stale after (hours)</label>
                  <input class="form-control form-control-sm" type="number" id="sa-<?= $pid ?>" name="stale_after_hours" min="1" max="720" value="<?= (int)$p['stale_after_hours'] ?>"></div>
                <div class="col-6"><label class="form-label mb-0" for="sx-<?= $pid ?>">When stale</label>
                  <select class="form-select form-select-sm" id="sx-<?= $pid ?>" name="stale_action">
                    <option value="keep" <?= $p['stale_action'] === 'keep' ? 'selected' : '' ?>>Keep last-known-good</option>
                    <option value="suspend" <?= $p['stale_action'] === 'suspend' ? 'selected' : '' ?>>Stop using the data</option></select></div>
              </div>
              <button class="btn btn-sm btn-primary mt-1">Save</button>
            </form>
            <div class="d-flex gap-2 mt-2">
              <form method="post"><?= $hid('refresh', $pid) ?><button class="btn btn-sm btn-outline-light">Refresh now</button></form>
              <form method="post"><?= $hid('test', $pid) ?><button class="btn btn-sm btn-outline-light">Test connection</button></form>
            </div>
            <?php if ((int)$p['builtin'] && $p['customer_id'] === null && $p['redistribution'] !== 'allowed' && $p['list_kind'] === 'block'): ?>
            <div class="mt-2 pt-2 border-top">
              <?php if ($p['redistribution_confirmed_at']): ?>
              <form method="post" class="d-flex align-items-center gap-2"><?= $hid('withdraw_redistribution', $pid) ?>
                <span>Served to firewalls: confirmed by <?= $h($p['redistribution_confirmed_by']) ?>.</span><button class="btn btn-link btn-sm p-0">Withdraw</button></form>
              <?php else: ?>
              <form method="post" class="vstack gap-1"><?= $hid('confirm_redistribution', $pid) ?>
                <div class="form-check"><input class="form-check-input" type="checkbox" name="ack" value="1" id="rd-<?= $pid ?>">
                  <label class="form-check-label" for="rd-<?= $pid ?>">We have permission (for example a licence) to serve this feed to our managed firewalls</label></div>
                <div><button class="btn btn-sm btn-outline-light">Confirm</button></div></form>
              <?php endif; ?>
            </div>
            <?php endif; ?>
            <?php endif; ?>
            <?php if ($p['auth_type'] !== 'none' && can('security.feed_credentials')): ?>
            <form method="post" class="input-group input-group-sm mt-2" autocomplete="off">
              <?= $hid('credential', $pid) ?>
              <input class="form-control" type="password" name="secret" placeholder="<?= $p['credential_enc'] ? 'Replace API key (empty removes it)' : 'API key' ?>" aria-label="API key">
              <button class="btn btn-outline-light">Store</button>
            </form>
            <?php endif; ?>
          </div>
          <div class="col-lg-4">
            <div class="fw-semibold mb-1">Versions</div>
            <?php if (!$p['versions']): ?><p class="text-muted">None yet.</p><?php else: ?>
            <table class="table table-sm table-compact mb-2">
              <thead><tr><th scope="col">#</th><th scope="col">Status</th><th scope="col" class="text-end">Entries</th><th scope="col">Change</th><th scope="col"><span class="visually-hidden">Actions</span></th></tr></thead>
              <tbody>
              <?php foreach ($p['versions'] as $v): ?>
                <tr><td><?= $h($v['version']) ?></td>
                    <td><?= $h($v['status']) ?><?= $v['reason'] ? '<div class="text-muted">' . $h($v['reason']) . '</div>' : '' ?></td>
                    <td class="text-end"><?= number_format((int)$v['entry_count']) ?></td>
                    <td>+<?= (int)$v['added_count'] ?> / -<?= (int)$v['removed_count'] ?><?= (int)$v['rejected_count'] ? '<div class="text-muted">' . (int)$v['rejected_count'] . ' lines refused</div>' : '' ?></td>
                    <td class="text-nowrap">
                      <?php if (can('security.feeds') && in_array($v['status'], ['held', 'superseded'], true)): ?>
                      <form method="post" class="d-inline"><?= $hid('activate', $pid) ?><input type="hidden" name="version_id" value="<?= (int)$v['id'] ?>">
                        <button class="btn btn-link btn-sm p-0"><?= $v['status'] === 'held' ? 'Approve' : 'Roll back to this' ?></button></form>
                      <?php endif; ?>
                      <?php if (can('security.feeds') && $v['status'] === 'held'): ?>
                      <form method="post" class="d-inline ms-1"><?= $hid('reject', $pid) ?><input type="hidden" name="version_id" value="<?= (int)$v['id'] ?>">
                        <button class="btn btn-link btn-sm p-0 text-danger">Reject</button></form>
                      <?php endif; ?>
                    </td></tr>
              <?php endforeach; ?>
              </tbody>
            </table>
            <?php endif; ?>
            <div class="fw-semibold mb-1">History</div>
            <?php if (!$p['events']): ?><p class="text-muted mb-0">No activity.</p><?php else: ?>
            <ul class="list-unstyled mb-0">
              <?php foreach ($p['events'] as $e): ?><li><span class="text-muted"><?= $h($e['at']) ?></span> <?= $h($e['kind']) ?>: <?= $h($e['detail']) ?></li><?php endforeach; ?>
            </ul>
            <?php endif; ?>
          </div>
        </div>
      </td></tr>
    <?php endforeach; ?>
    </tbody>
  </table></div>
</div>

<details class="mb-3"<?= $manual ? ' open' : '' ?>><summary class="fw-medium mb-2">Manual block and allow entries, and custom feeds</summary>
<div class="row g-3">
  <div class="col-lg-7">
    <div class="card p-3 h-100" id="manual">
      <h2 class="section-title">Manual block and allow entries</h2>
      <?php if (can('security.lists')): ?>
      <form method="post" class="row g-1 mb-2 small">
        <?= $hid('manual_add') ?>
        <div class="col-md-2"><select class="form-select form-select-sm" name="list_kind" aria-label="List"><option value="block">Block</option><option value="allow">Allow</option></select></div>
        <div class="col-md-3"><input class="form-control form-control-sm" name="value" placeholder="IP or CIDR" aria-label="IP or CIDR" required></div>
        <div class="col-md-4"><input class="form-control form-control-sm" name="reason" placeholder="Reason (required)" aria-label="Reason" required maxlength="255"></div>
        <div class="col-md-3"><input class="form-control form-control-sm" name="ticket" placeholder="Ticket (optional)" aria-label="Ticket" maxlength="64"></div>
        <div class="col-md-4"><select class="form-select form-select-sm" name="customer_id" aria-label="Customer">
          <?php if ($scoped === null): ?><option value="">All customers</option><?php endif; ?>
          <?php foreach ($customers as $cid => $cn): ?><option value="<?= (int)$cid ?>"><?= $h($cn) ?></option><?php endforeach; ?></select></div>
        <div class="col-md-4"><input class="form-control form-control-sm" type="datetime-local" name="expires_at" aria-label="Expires (optional)" title="Expires (optional)"></div>
        <div class="col-md-4"><button class="btn btn-sm btn-primary w-100">Add</button></div>
      </form>
      <?php endif; ?>
      <?php if (!$manual): ?><p class="small text-muted mb-0">No manual entries.</p><?php else: ?>
      <table class="table table-sm table-compact small mb-0">
        <thead><tr><th scope="col">List</th><th scope="col">Network</th><th scope="col">Customer</th><th scope="col">Reason</th><th scope="col">Expires</th><th scope="col">By</th><th scope="col"><span class="visually-hidden">Actions</span></th></tr></thead>
        <tbody>
        <?php foreach ($manual as $m): ?>
          <tr><td><span class="status-badge tone-<?= $m['list_kind'] === 'allow' ? 'success' : 'danger' ?>"><?= $h($m['list_kind']) ?></span></td>
              <td class="font-monospace"><a href="/security_lookup.php?q=<?= urlencode($m['value']) ?>"><?= $h($m['value']) ?></a></td>
              <td><?= $m['customer_name'] ? $h($m['customer_name']) : 'All' ?></td>
              <td><?= $h($m['reason']) ?><?= $m['ticket'] ? ' <span class="text-muted">(' . $h($m['ticket']) . ')</span>' : '' ?></td>
              <td><?= $m['expires_at'] ? $h($m['expires_at']) : 'never' ?></td><td><?= $h($m['created_by']) ?></td>
              <td><?php if (can('security.lists')): ?><form method="post" data-confirm="Remove this entry?"><?= $hid('manual_revoke', (int)$m['id']) ?>
                <button class="btn btn-link btn-sm p-0 text-danger">Remove</button></form><?php endif; ?></td></tr>
        <?php endforeach; ?>
        </tbody>
      </table>
      <?php endif; ?>
    </div>
  </div>
  <div class="col-lg-5">
    <div class="card p-3 h-100">
      <h2 class="section-title">Add a custom feed</h2>
      <?php if (can('security.feeds')): ?>
      <form method="post" class="vstack gap-1 small">
        <?= $hid('custom_save') ?>
        <input class="form-control form-control-sm" name="name" placeholder="Name" aria-label="Name" required maxlength="120">
        <input class="form-control form-control-sm" name="source_url" placeholder="https://..." aria-label="Feed URL" required maxlength="500">
        <input class="form-control form-control-sm" name="description" placeholder="Description (optional)" aria-label="Description" maxlength="500">
        <div class="row g-1">
          <div class="col-6"><select class="form-select form-select-sm" name="format" aria-label="Format">
            <?php foreach (SECURITY_FEED_FORMATS as $k => $label): if ($k === 'abuseipdb_json') { continue; } ?><option value="<?= $h($k) ?>"><?= $h($label) ?></option><?php endforeach; ?></select></div>
          <div class="col-6"><select class="form-select form-select-sm" name="category" aria-label="Category">
            <?php foreach (SECURITY_FEED_CATEGORIES as $k => $label): if ($k === 'geo') { continue; } ?><option value="<?= $h($k) ?>" <?= $k === 'custom' ? 'selected' : '' ?>><?= $h($label) ?></option><?php endforeach; ?></select></div>
          <div class="col-6"><select class="form-select form-select-sm" name="list_kind" aria-label="List kind"><option value="block">Block list</option><option value="allow">Allow list</option></select></div>
          <div class="col-6"><select class="form-select form-select-sm" name="customer_id" aria-label="Customer">
            <?php if ($scoped === null): ?><option value="">All customers</option><?php endif; ?>
            <?php foreach ($customers as $cid => $cn): ?><option value="<?= (int)$cid ?>"><?= $h($cn) ?></option><?php endforeach; ?></select></div>
        </div>
        <div class="d-flex gap-3 flex-wrap">
          <?php foreach (['ipv4' => 'IPv4', 'ipv6' => 'IPv6', 'domain' => 'Domains', 'url' => 'URLs'] as $k => $label): ?>
          <div class="form-check"><input class="form-check-input" type="checkbox" name="data_types[]" value="<?= $k ?>" id="dt-<?= $k ?>" <?= $k === 'ipv4' ? 'checked' : '' ?>>
            <label class="form-check-label" for="dt-<?= $k ?>"><?= $label ?></label></div>
          <?php endforeach; ?>
        </div>
        <input class="form-control form-control-sm" type="number" name="refresh_minutes" value="1440" min="15" aria-label="Refresh minutes" title="Refresh interval in minutes">
        <button class="btn btn-sm btn-primary">Add feed (disabled)</button>
        <div class="text-muted">HTTPS only. Private and internal addresses are refused. Domain and URL feeds are kept as domains and URLs and never turned into address lists.</div>
      </form>
      <?php else: ?><p class="small text-muted mb-0">Adding feeds needs the threat-intelligence management permission.</p><?php endif; ?>
    </div>
  </div>
</div>
</details>
<?php include __DIR__ . '/inc/footer.php'; ?>
