<?php
/**
 * Administration > Integrations > Connected Applications (Agit8or Connect, 3.86.0).
 *
 * Application catalog (bundled, hash-verified), connections with status, pairing in both directions (code
 * flow), administrator approval with the SAS, customer mapping, Test connection, test alert, suspend / resume,
 * key rotation, revoke and the kill switch. Off by default.
 */
require_once __DIR__ . '/inc/bootstrap.php';
require_once __DIR__ . '/inc/connect/pairing.php';

$action = (string)($_POST['action'] ?? '');
$need = match ($action) {
    '' => 'connect.view',
    'approve', 'reject' => 'connect.approve',
    'map' => 'connect.map',
    'revoke', 'kill_on', 'kill_off' => 'connect.revoke',
    default => 'connect.manage',
};
require_permission($need);

$actor = (string)($_SESSION['username'] ?? 'unknown');
$h = fn($s) => htmlspecialchars((string)$s, ENT_QUOTES, 'UTF-8');
$notice = null;
$noticeType = 'info';
$shownCode = null;
$testResult = null;
$testFor = 0;

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    if (!csrf_verify($_POST['csrf'] ?? '')) {
        [$notice, $noticeType] = ['Invalid CSRF token.', 'danger'];
    } else {
        $id = (int)($_POST['id'] ?? 0);
        try {
            switch ($action) {
                case 'enable':
                    if (opnmgr_master_key() === null) {
                        throw new RuntimeException('Set OPNMGR_MASTER_KEY first: Connect keys are encrypted with a key derived from it.');
                    }
                    $base = trim((string)($_POST['base_url'] ?? ''));
                    if ($base !== '' && !preg_match('#^https://[A-Za-z0-9.-]+(:[0-9]{1,5})?$#', $base)) {
                        throw new RuntimeException('The public address must be https://host[:port] with no path.');
                    }
                    connect_set_setting('connect_public_base_url', $base);
                    connect_installation_id();
                    connect_set_setting('connect_enabled', '1');
                    connect_audit('connect.enabled', null, "Agit8or Connect enabled by {$actor}");
                    $notice = 'Agit8or Connect enabled. Peers can reach this installation only once the nginx routes are installed (deploy/nginx-agit8or-connect.conf).';
                    break;
                case 'disable':
                    connect_set_setting('connect_enabled', '0');
                    connect_audit('connect.disabled', null, "Agit8or Connect disabled by {$actor}");
                    $notice = 'Agit8or Connect disabled. Endpoints answer 404; connections are kept.';
                    break;
                case 'create_code':
                    $shownCode = connect_create_invitation($actor);
                    break;
                case 'initiate':
                    $offer = array_map('intval', (array)($_POST['offer'] ?? []));
                    $r = connect_initiate((string)$_POST['peer_url'], (string)$_POST['code'], $offer, $actor, !empty($_POST['private_network']));
                    $notice = "Pairing request accepted by {$r['peer']}. Compare this code with the one shown there: {$r['sas']}. Then approve on the other side and press Check status.";
                    break;
                case 'poll':
                    $st = connect_poll($id);
                    $notice = "Status: {$st}.";
                    break;
                case 'approve':
                    $map = [];
                    foreach ((array)($_POST['map'] ?? []) as $cust => $tenant) {
                        if (trim((string)$tenant) !== '') {
                            $map[(int)$cust] = (string)$tenant;
                        }
                    }
                    connect_approve($id, array_map('strval', (array)($_POST['scopes'] ?? [])), $map, $actor);
                    $notice = 'Connection approved. Add a routing rule to its destination on the Integrations page to start sending alerts.';
                    break;
                case 'reject':
                    connect_approve($id, [], [], $actor, true);
                    $notice = 'Pairing rejected.';
                    break;
                case 'test':
                    $testResult = connect_test($id);
                    $testFor = $id;
                    break;
                case 'test_alert':
                    require_once __DIR__ . '/inc/integrations/delivery.php';
                    $dest = connect_destination_for($id);
                    if (!$dest) {
                        throw new RuntimeException('This connection has no destination yet.');
                    }
                    $r = integration_send_test((int)$dest['id'], $actor);
                    [$notice, $noticeType] = $r['ok'] ? ['Test alert delivered (sent to the first customer the peer granted).', 'success']
                                                      : ['Test alert not delivered: ' . ($r['error'] ?: $r['status']), 'danger'];
                    break;
                case 'suspend':
                    connect_suspend($id, $actor);
                    $notice = 'Connection suspended: no tokens, nothing delivered.';
                    break;
                case 'resume':
                    connect_resume($id, $actor);
                    $notice = 'Connection resumed.';
                    break;
                case 'rotate':
                    $r = connect_rotate_key($id, $actor);
                    [$notice, $noticeType] = $r['ok'] ? ['Key rotated; the previous key is accepted for 24 hours.', 'success'] : ['Rotation failed: ' . $r['error'], 'danger'];
                    break;
                case 'revoke':
                    connect_revoke($id, $actor, !empty($_POST['notify']));
                    $notice = 'Connection revoked. Keys wiped, customer access removed; records kept.';
                    break;
                case 'kill_on':
                    connect_set_kill_switch(true, $actor);
                    [$notice, $noticeType] = ['Kill switch engaged: every connection suspended, every API call refused.', 'warning'];
                    break;
                case 'kill_off':
                    connect_set_kill_switch(false, $actor);
                    $notice = 'Kill switch released. Connections stay suspended until resumed one by one.';
                    break;
                case 'map':
                    $cust = (int)($_POST['customer_id'] ?? 0);
                    $tenant = trim((string)($_POST['peer_tenant'] ?? ''));
                    $c = connect_connection($id);
                    if (!$c || $c['state'] !== 'active' || $cust <= 0 || !preg_match(\Agit8or\Connect\Tenants::TENANT_ID_RE, $tenant)) {
                        throw new RuntimeException('Choose an active connection, a customer and the peer\'s id for it.');
                    }
                    db()->prepare('INSERT INTO connect_tenant_grants (connection_id, direction, customer_id, remote_tenant_id, scopes, granted_by)
                                   VALUES (?, "local", ?, ?, ?, ?) ON DUPLICATE KEY UPDATE customer_id = VALUES(customer_id), active = 1')
                        ->execute([$id, $cust, $tenant, $c['local_scopes_granted'], $actor]);
                    db()->prepare('INSERT INTO connect_mapping_history (connection_id, customer_id, action, detail, actor) VALUES (?, ?, "grant", ?, ?)')
                        ->execute([$id, $cust, "mapped to the peer's {$tenant}", $actor]);
                    connect_audit('connect.mapping.changed', $id, "Customer {$cust} mapped to the peer's {$tenant} by {$actor}");
                    $notice = 'Mapping saved.';
                    break;
                case 'unmap':
                    db()->prepare('UPDATE connect_tenant_grants SET active = 0 WHERE id = ? AND connection_id = ?')->execute([(int)$_POST['grant_id'], $id]);
                    db()->prepare('INSERT INTO connect_mapping_history (connection_id, action, detail, actor) VALUES (?, "revoke", ?, ?)')
                        ->execute([$id, 'grant ' . (int)$_POST['grant_id'] . ' revoked', $actor]);
                    connect_audit('connect.mapping.changed', $id, "Customer mapping revoked by {$actor}");
                    $notice = 'Mapping removed: that customer is unreachable through this connection immediately.';
                    break;
                case 'retry_inbound':
                    db()->prepare('UPDATE connect_inbound_events SET state = "failed" WHERE connection_id = ? AND state = "failed"')->execute([$id]);
                    $n = 0;
                    $rows = db()->prepare('SELECT id FROM connect_inbound_events WHERE connection_id = ? AND state = "failed" LIMIT 100');
                    $rows->execute([$id]);
                    foreach ($rows->fetchAll(PDO::FETCH_COLUMN) as $rid) {
                        try {
                            connect_process_inbound_row((int)$rid);
                            $n++;
                        } catch (Throwable $e) {
                        }
                    }
                    $notice = "{$n} failed inbound event(s) processed.";
                    break;
                default:
                    throw new RuntimeException('Unknown action.');
            }
            if ($noticeType === 'info') {
                $noticeType = 'success';
            }
        } catch (Throwable $e) {
            [$notice, $noticeType] = [$e->getMessage(), 'danger'];
        }
    }
}

$enabled = connect_enabled();
$catalogError = null;
try {
    $catalog = connect_catalog();
} catch (Throwable $e) {
    $catalog = null;
    $catalogError = $e->getMessage();
}
$connections = [];
try {
    $connections = connect_connections();
} catch (Throwable $e) {
    $notice ??= 'Run scripts/migrate.php: the Connect tables are missing.';
}
$customers = db()->query('SELECT id, name FROM customers WHERE is_active = 1 ORDER BY name')->fetchAll(PDO::FETCH_KEY_PAIR);
$stateBadge = ['active' => 'success', 'suspended' => 'warning', 'revoked' => 'secondary', 'rejected' => 'secondary', 'expired' => 'secondary',
               'awaiting_local_approval' => 'info', 'awaiting_peer_approval' => 'info', 'pending_pairing' => 'secondary'];
$statusBadge = ['available' => 'success', 'preview' => 'info', 'planned' => 'secondary', 'deprecated' => 'warning', 'unsupported' => 'dark'];

include __DIR__ . '/inc/header.php';
?>
<div class="d-flex align-items-center mb-3 flex-wrap gap-2">
  <h4 class="mb-0 me-3">Connected Applications</h4>
  <span class="badge bg-<?= $enabled ? 'success' : 'secondary' ?>"><?= $enabled ? 'Agit8or Connect on' : 'Agit8or Connect off' ?></span>
  <?php if (connect_kill_switch()): ?><span class="badge bg-danger">Kill switch engaged</span><?php endif; ?>
  <span class="small text-muted ms-auto">Preview: the Agit8or Connect protocol has not been independently security-reviewed.</span>
</div>
<?php if ($notice !== null): ?><div class="alert alert-<?= $h($noticeType) ?>"><?= $h($notice) ?></div><?php endif; ?>
<?php if ($shownCode): ?>
  <div class="alert alert-warning">
    <strong>Pairing code: <span class="font-monospace fs-5"><?= $h($shownCode['code']) ?></span></strong>
    <div class="small">Enter it in the other application within 10 minutes, together with this address:
      <code><?= $h(connect_base_url()) ?></code>. It is shown only now and works once.</div>
  </div>
<?php endif; ?>

<div class="row g-3">
  <div class="col-lg-4">
    <div class="card p-3 h-100">
      <h6>This installation</h6>
      <?php if (!$enabled): ?>
        <p class="small text-muted">Connect is off: the endpoints answer 404 and nothing is sent. Turning it on generates this installation's identity.</p>
        <?php if (can('connect.manage')): ?>
        <form method="post" class="vstack gap-2">
          <input type="hidden" name="csrf" value="<?= $h(csrf_token()) ?>"><input type="hidden" name="action" value="enable">
          <label class="small" for="base_url">Public address peers use (optional)</label>
          <input id="base_url" name="base_url" class="form-control form-control-sm" placeholder="<?= $h(connect_base_url()) ?>">
          <button class="btn btn-primary btn-sm">Turn on Agit8or Connect</button>
        </form>
        <?php endif; ?>
      <?php else: ?>
        <dl class="small mb-2">
          <dt>Address</dt><dd><code><?= $h(connect_base_url()) ?></code></dd>
          <dt>Installation id</dt><dd><code><?= $h(connect_installation_id()) ?></code></dd>
        </dl>
        <?php if (can('connect.manage')): ?>
        <form method="post" class="mb-2"><input type="hidden" name="csrf" value="<?= $h(csrf_token()) ?>"><input type="hidden" name="action" value="create_code">
          <button class="btn btn-outline-light btn-sm w-100">Create a pairing code (the other application connects to us)</button></form>
        <form method="post" class="d-inline"><input type="hidden" name="csrf" value="<?= $h(csrf_token()) ?>"><input type="hidden" name="action" value="disable">
          <button class="btn btn-link btn-sm p-0">Turn off</button></form>
        <?php endif; ?>
        <?php if (can('connect.revoke')): ?>
        <form method="post" class="d-inline ms-3" onsubmit="return confirm('Suspend every connection and refuse every API call?')">
          <input type="hidden" name="csrf" value="<?= $h(csrf_token()) ?>"><input type="hidden" name="action" value="<?= connect_kill_switch() ? 'kill_off' : 'kill_on' ?>">
          <button class="btn btn-link btn-sm p-0 text-danger"><?= connect_kill_switch() ? 'Release kill switch' : 'Kill switch' ?></button></form>
        <?php endif; ?>
      <?php endif; ?>
    </div>
  </div>
  <div class="col-lg-8">
    <div class="card p-3 h-100">
      <h6>Applications</h6>
      <?php if ($catalogError): ?>
        <div class="alert alert-danger small mb-0">The bundled application catalog failed verification and is not used: <?= $h($catalogError) ?></div>
      <?php elseif ($catalog): ?>
      <div class="row g-2">
        <?php foreach ($catalog->applications as $app): if ($app['id'] === CONNECT_APP_TYPE) { continue; } $cs = $app['connect']['status']; ?>
        <div class="col-md-6">
          <div class="d-flex gap-2 align-items-start border rounded p-2 h-100">
            <span class="d-inline-flex align-items-center justify-content-center rounded fw-bold text-white flex-shrink-0" style="width:2.2rem;height:2.2rem;background:<?= $h($app['icon']['color']) ?>"><?= $h($app['icon']['monogram']) ?></span>
            <div class="small">
              <div class="fw-semibold"><?= $h($app['display_name']) ?> <span class="badge bg-<?= $statusBadge[$cs] ?? 'secondary' ?>">Connect: <?= $h($cs) ?></span></div>
              <div class="text-muted"><?= $h($app['description']) ?></div>
              <?php if ($app['id'] === 'clientst0r' && $enabled && can('connect.manage')): ?>
                <button class="btn btn-sm btn-outline-primary mt-1" type="button" data-bs-toggle="collapse" data-bs-target="#pair-cs">Connect Clientst0r</button>
              <?php endif; ?>
            </div>
          </div>
        </div>
        <?php endforeach; ?>
      </div>
      <div class="small text-muted mt-2">Catalog <?= $h($catalog->version) ?> (bundled, verified). Descriptions only: nothing here grants access.</div>
      <?php endif; ?>
      <?php if ($enabled && can('connect.manage')): ?>
      <div class="collapse mt-3" id="pair-cs">
        <form method="post" class="border rounded p-2 vstack gap-2">
          <input type="hidden" name="csrf" value="<?= $h(csrf_token()) ?>"><input type="hidden" name="action" value="initiate">
          <div class="small">1. In Clientst0r, open <em>Administration &gt; Integrations &gt; Connected Applications</em> and create a pairing code.
            2. Enter its address and the code here. 3. Compare the 8-digit code both screens show, then approve on both sides.</div>
          <input name="peer_url" class="form-control form-control-sm" placeholder="https://clientst0r.example.com" required aria-label="Clientst0r address">
          <input name="code" class="form-control form-control-sm font-monospace" placeholder="XXXXX-XXXXX" required autocomplete="off" aria-label="Pairing code">
          <label class="small">Customers to offer for mapping (names are shown to the other administrator)</label>
          <select name="offer[]" multiple class="form-select form-select-sm" size="5" aria-label="Customers to offer">
            <?php foreach ($customers as $cid => $cname): ?><option value="<?= (int)$cid ?>"><?= $h($cname) ?></option><?php endforeach; ?>
          </select>
          <label class="small"><input type="checkbox" name="private_network" value="1"> The address is on a private network (I approve it)</label>
          <button class="btn btn-primary btn-sm">Send pairing request</button>
        </form>
      </div>
      <?php endif; ?>
    </div>
  </div>
</div>

<div class="card p-3 mt-3">
  <h6>Connections</h6>
  <?php if (!$connections): ?><div class="text-muted small">No connections.</div><?php endif; ?>
  <?php foreach ($connections as $c): $cid = (int)$c['id'];
        $grants = connect_grants($cid, 'local');
        $peerGrants = connect_grants($cid, 'peer');
        $stats = db()->prepare("SELECT state, COUNT(*) FROM connect_inbound_events WHERE connection_id = ? GROUP BY state"); $stats->execute([$cid]);
        $in = $stats->fetchAll(PDO::FETCH_KEY_PAIR);
        $dest = connect_destination_for($cid);
        $out = [];
        if ($dest) { $q = db()->prepare("SELECT status, COUNT(*) FROM integration_deliveries WHERE destination_id = ? GROUP BY status"); $q->execute([(int)$dest['id']]); $out = $q->fetchAll(PDO::FETCH_KEY_PAIR); }
        $keys = db()->prepare('SELECT state, activated_at FROM connect_keys WHERE connection_id = ? AND owner = "local" AND state IN ("active","retiring","staged") ORDER BY id DESC'); $keys->execute([$cid]);
        $keyRows = $keys->fetchAll(PDO::FETCH_ASSOC);
  ?>
  <div class="border rounded p-2 mb-2">
    <div class="d-flex flex-wrap gap-2 align-items-center">
      <strong><?= $h($c['peer_display_name'] ?: $c['peer_app_type']) ?></strong>
      <span class="badge bg-<?= $stateBadge[$c['state']] ?? 'secondary' ?>"><?= $h(str_replace('_', ' ', $c['state'])) ?></span>
      <span class="small text-muted"><?= $h($c['peer_origin']) ?> · <?= $h($c['role']) ?> · agit8or-connect/1<?= str_contains($c['negotiated_extensions'], CONNECT_PROFILE_EXTENSION) ? ' · ' . CONNECT_PROFILE : '' ?></span>
      <?php if ($c['sas']): ?><span class="small ms-auto">Pairing code compared: <code><?= $h($c['sas']) ?></code></span><?php endif; ?>
    </div>
    <div class="row small mt-1 g-2">
      <div class="col-md-4">Peer may: <?= $h($c['local_scopes_granted'] ?: '—') ?><br>We may: <?= $h($c['peer_scopes_granted'] ?: '—') ?></div>
      <div class="col-md-4">Last success: <?= $h($c['last_success_at'] ?? 'never') ?><br>Last event in / out: <?= $h($c['last_event_in_at'] ?? '—') ?> / <?= $h($c['last_event_out_at'] ?? '—') ?>
        <?php if ($c['last_error']): ?><br><span class="text-warning">Last error (<?= $h($c['last_error_at']) ?>): <?= $h($c['last_error']) ?></span><?php endif; ?></div>
      <div class="col-md-4">Outbound: <?= (int)($out['succeeded'] ?? 0) ?> sent, <?= (int)(($out['pending'] ?? 0) + ($out['retry'] ?? 0)) ?> pending, <?= (int)($out['dead'] ?? 0) ?> failed
        <br>Inbound: <?= (int)($in['processed'] ?? 0) ?> processed, <?= (int)($in['failed'] ?? 0) ?> failed, <?= (int)($in['ignored'] ?? 0) ?> ignored
        <br>Key: <?= $keyRows ? $h($keyRows[0]['state']) . ' since ' . date('Y-m-d', (int)$keyRows[0]['activated_at']) : '—' ?></div>
    </div>
    <?php if ($c['state'] === 'awaiting_local_approval' && can('connect.approve')):
          $pp = db()->prepare("SELECT data FROM connect_pairing WHERE connection_id = ? ORDER BY id DESC LIMIT 1"); $pp->execute([$cid]);
          $proposed = (json_decode((string)$pp->fetchColumn(), true) ?: [])['proposed_tenants'] ?? []; ?>
      <form method="post" class="border-top mt-2 pt-2 small">
        <input type="hidden" name="csrf" value="<?= $h(csrf_token()) ?>"><input type="hidden" name="id" value="<?= $cid ?>">
        <p class="mb-1"><strong>Approve only if <code><?= $h($c['sas']) ?></code> matches the code shown in <?= $h($c['peer_display_name']) ?>.</strong></p>
        <div class="mb-1">Allow the peer to:
          <?php foreach (array_filter(explode(' ', $c['peer_requested_scopes'])) as $sc): $known = CONNECT_SCOPES[$sc] ?? null; ?>
            <label class="me-2"><input type="checkbox" name="scopes[]" value="<?= $h($sc) ?>" <?= $known && $known['available'] ? 'checked' : 'disabled' ?>> <?= $h($sc) ?><?= $known ? '' : ' (not offered here)' ?></label>
          <?php endforeach; ?>
        </div>
        <div class="mb-1">Customers it may name (the peer's id for each; leave empty to keep a customer unreachable):</div>
        <table class="table table-sm table-dark mb-2"><tbody>
        <?php
          $suggest = [];
          foreach ($peerGrants as $pg) { $suggest[(int)$pg['customer_id']] = $pg['remote_tenant_id']; }
          foreach ($proposed as $pt) { foreach ($customers as $cuid => $cname) { if (strcasecmp(trim((string)($pt['label'] ?? '')), $cname) === 0) { $suggest[$cuid] ??= (string)$pt['id']; } } }
          foreach ($customers as $cuid => $cname): ?>
          <tr><td><?= $h($cname) ?></td><td><input name="map[<?= (int)$cuid ?>]" value="<?= $h($suggest[$cuid] ?? '') ?>" class="form-control form-control-sm" placeholder="peer tenant id" aria-label="Peer tenant for <?= $h($cname) ?>"></td>
            <td class="text-muted"><?= isset($suggest[$cuid]) ? 'suggested (exact name / peer grant) - confirm' : '' ?></td></tr>
        <?php endforeach; ?>
        </tbody></table>
        <button class="btn btn-success btn-sm" name="action" value="approve">Approve</button>
        <button class="btn btn-outline-danger btn-sm" name="action" value="reject">Reject</button>
      </form>
    <?php endif; ?>
    <?php if ($c['state'] === 'active'): ?>
      <details class="mt-2 small"><summary>Customer mapping (<?= count($grants) ?> mapped here, <?= count($peerGrants) ?> granted by the peer)</summary>
        <table class="table table-sm table-dark mb-1"><thead><tr><th>Customer</th><th>Peer's id</th><th>Peer granted us</th><th></th></tr></thead><tbody>
        <?php foreach ($customers as $cuid => $cname):
              $g = array_values(array_filter($grants, fn($x) => (int)$x['customer_id'] === (int)$cuid))[0] ?? null;
              $pg = array_values(array_filter($peerGrants, fn($x) => (int)$x['customer_id'] === (int)$cuid))[0] ?? null;
              if (!$g && !$pg) { continue; } ?>
          <tr><td><?= $h($cname) ?></td><td><?= $h($g['remote_tenant_id'] ?? '—') ?></td><td><?= $pg ? 'yes' : '<span class="text-warning">no: alerts for this customer are not sent</span>' ?></td>
            <td><?php if ($g && can('connect.map')): ?><form method="post" class="d-inline"><input type="hidden" name="csrf" value="<?= $h(csrf_token()) ?>"><input type="hidden" name="id" value="<?= $cid ?>"><input type="hidden" name="grant_id" value="<?= (int)$g['id'] ?>"><button class="btn btn-link btn-sm p-0" name="action" value="unmap">remove</button></form><?php endif; ?></td></tr>
        <?php endforeach; ?></tbody></table>
        <?php if (can('connect.map')): ?>
        <form method="post" class="d-flex gap-1 flex-wrap"><input type="hidden" name="csrf" value="<?= $h(csrf_token()) ?>"><input type="hidden" name="id" value="<?= $cid ?>">
          <select name="customer_id" class="form-select form-select-sm w-auto" aria-label="Customer"><?php foreach ($customers as $cuid => $cname): ?><option value="<?= (int)$cuid ?>"><?= $h($cname) ?></option><?php endforeach; ?></select>
          <input name="peer_tenant" class="form-control form-control-sm w-auto" placeholder="peer tenant id" aria-label="Peer tenant id">
          <button class="btn btn-outline-light btn-sm" name="action" value="map">Map</button></form>
        <?php endif; ?>
        <div class="text-muted mt-1">Unmapped customers are never sent to <?= $h($c['peer_display_name']) ?>, and it cannot name them.</div>
      </details>
    <?php endif; ?>
    <?php if ($testFor === $cid && $testResult): ?>
      <ul class="small mt-2 mb-0"><?php foreach ($testResult as $step => $r): ?>
        <li><span class="badge bg-<?= $r['status'] === 'pass' ? 'success' : ($r['status'] === 'fail' ? 'danger' : 'secondary') ?>"><?= $h($r['status']) ?></span> <?= $h($step) ?>: <?= $h($r['detail']) ?></li>
      <?php endforeach; ?></ul>
    <?php endif; ?>
    <div class="d-flex flex-wrap gap-1 mt-2">
      <?php $btn = function (string $act, string $label, string $cls = 'outline-light', string $confirm = '') use ($h, $cid) {
          echo '<form method="post" class="d-inline"' . ($confirm ? ' onsubmit="return confirm(\'' . $h($confirm) . '\')"' : '') . '><input type="hidden" name="csrf" value="' . $h(csrf_token()) . '"><input type="hidden" name="id" value="' . $cid . '"><input type="hidden" name="action" value="' . $h($act) . '"><button class="btn btn-' . $cls . ' btn-sm">' . $h($label) . '</button></form>';
      }; ?>
      <?php if ($c['state'] === 'awaiting_peer_approval' && can('connect.manage')) { $btn('poll', 'Check status'); } ?>
      <?php if ($c['state'] === 'active' && can('connect.manage')) { $btn('test', 'Test connection'); $btn('test_alert', 'Send test alert'); $btn('rotate', 'Rotate key'); $btn('suspend', 'Suspend', 'outline-warning'); $btn('retry_inbound', 'Retry failed inbound'); } ?>
      <?php if ($c['state'] === 'suspended' && can('connect.manage')) { $btn('resume', 'Resume'); } ?>
      <?php if (!in_array($c['state'], ['revoked', 'rejected', 'expired'], true) && can('connect.revoke')) { $btn('revoke', 'Revoke', 'outline-danger', 'Revoke this connection? Keys are wiped and it cannot be resumed.'); } ?>
    </div>
  </div>
  <?php endforeach; ?>
</div>
<?php include __DIR__ . '/inc/footer.php'; ?>
