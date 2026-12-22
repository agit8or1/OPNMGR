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
require_once __DIR__ . '/inc/connect/server.php';    // connect_grants(): the page failed as soon as a connection existed
require_once __DIR__ . '/inc/connect/inbound.php';   // connect_destination_for()
require_once __DIR__ . '/inc/connect/directory.php'; // connect_health_summary() (3.138.0)

$action = (string)($_POST['action'] ?? '');
$need = match ($action) {
    '' => 'connect.view',
    'approve', 'reject' => 'connect.approve',
    'map' => 'connect.map',
    'revoke', 'disconnect', 'kill_on', 'kill_off' => 'connect.revoke',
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

if (isset($_SESSION['connect_flash'])) {
    [$noticeType, $notice] = $_SESSION['connect_flash'];
    unset($_SESSION['connect_flash']);
}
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
                case 'disconnect':
                    // Disconnect tells the peer first (signed connect.connection.revoked, best effort); Revoke acts locally only.
                    connect_revoke($id, $actor, $action === 'disconnect' || !empty($_POST['notify']));
                    $notice = ($action === 'disconnect' ? 'Disconnected: the peer was notified. ' : 'Connection revoked. ')
                        . 'Keys wiped, customer access removed; records kept.';
                    break;
                case 'retry_deliveries':
                    $dest = connect_destination_for($id);
                    $n = 0;
                    if ($dest) {
                        $rs = db()->prepare("UPDATE integration_deliveries SET status = 'pending', next_attempt_at = NOW(), attempts = 0, lease_until = NULL, lease_token = NULL
                                             WHERE destination_id = ? AND status = 'dead'");
                        $rs->execute([(int)$dest['id']]);
                        $n = $rs->rowCount();
                    }
                    connect_audit('connect.deliveries.retried', $id, "{$n} failed deliveries queued again by {$actor}");
                    $notice = "{$n} failed deliveries queued again.";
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
                        ->execute([$id, $cust, $tenant, implode(' ', array_diff(array_filter(explode(' ', $c['local_scopes_granted'])), ['customers:discover'])), $actor]);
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
                case 'sync_settings':
                    require_once __DIR__ . '/inc/connect/sync.php';
                    $set = [];
                    foreach (array_keys(CONNECT_SYNC_KINDS) as $k) {
                        $set["sync_{$k}"] = !empty($_POST["sync_{$k}"]) ? 1 : 0;
                    }
                    $set['share_hardware'] = !empty($_POST['share_hardware']) ? 1 : 0;
                    // Health and VPN at most every N minutes unless connectivity changes; a full reconciliation every N hours.
                    $set['sync_health_seconds'] = max(1, min(60, (int)($_POST['sync_health_minutes'] ?? 5))) * 60;
                    $set['sync_reconcile_seconds'] = max(1, min(168, (int)($_POST['sync_reconcile_hours'] ?? 24))) * 3600;
                    connect_update($id, $set);
                    connect_audit('connect.sync.settings', $id, "Synchronisation settings changed by {$actor}", $set);
                    $notice = 'Synchronisation settings saved. Changes are sent every five minutes.';
                    break;
                case 'sync_now':
                    require_once __DIR__ . '/inc/connect/sync.php';
                    $t = connect_sync_run($id);
                    $notice = "Synchronisation: {$t['sent']} sent, {$t['unchanged']} unchanged, {$t['failed']} failed, {$t['skipped']} skipped.";
                    break;
                case 'routing_template':
                    require_once __DIR__ . '/inc/connect/routing.php';
                    $cust = (int)($_POST['template_customer'] ?? 0);
                    $r = connect_routing_template_apply($id, (string)($_POST['template'] ?? ''), $actor, $cust > 0 ? $cust : null);
                    if (!$r['ok']) {
                        throw new RuntimeException($r['error']);
                    }
                    $notice = $r['created'] ? 'Routing rule created. Edit or delete it on the Integrations page.' : 'That template is already applied.';
                    break;
                case 'qc_start':
                    require_once __DIR__ . '/inc/connect/quick_connect.php';
                    $egress = preg_split('/[\s,]+/', (string)($_POST['egress'] ?? ''), -1, PREG_SPLIT_NO_EMPTY);
                    $url = connect_qc_start((string)$_POST['peer_url'], $egress, array_map('intval', (array)($_POST['offer'] ?? [])), $actor, session_id());
                    header('Location: ' . $url, true, 303);
                    exit;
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
// Customers (offer lists, mapping tables) only within the user's customer scope (inc/scope.php).
[$custScope, $custScopeParams] = scope_sql('id');
$customers = db()->prepare("SELECT id, name FROM customers WHERE is_active = 1 AND {$custScope} ORDER BY name");
$customers->execute($custScopeParams);
$customers = $customers->fetchAll(PDO::FETCH_KEY_PAIR);
$stateBadge = ['active' => 'success', 'suspended' => 'warning', 'revoked' => 'secondary', 'rejected' => 'secondary', 'expired' => 'secondary',
               'awaiting_local_approval' => 'info', 'awaiting_peer_approval' => 'info', 'pending_pairing' => 'secondary'];
$statusBadge = ['available' => 'success', 'preview' => 'info', 'planned' => 'secondary', 'deprecated' => 'warning', 'unsupported' => 'dark'];

include __DIR__ . '/inc/header.php';
?>
<link rel="stylesheet" href="/assets/css/pages/connected_applications.css?v=<?= rawurlencode(APP_VERSION) ?>">
<div class="page-header"><h1>Connected Applications</h1>
  <div class="page-actions align-items-center">
    <span class="status-badge tone-<?= $enabled ? 'success' : 'secondary' ?>"><?= $enabled ? 'Agit8or Connect on' : 'Agit8or Connect off' ?></span>
    <?php if (connect_kill_switch()): ?><span class="status-badge tone-danger">Kill switch engaged</span><?php endif; ?>
  </div>
  <p class="page-description">Preview: the Agit8or Connect protocol has not been independently security-reviewed.</p></div>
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
      <h2 class="h6">This installation</h2>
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
        <form method="post" class="d-inline ms-3" data-confirm="Suspend every connection and refuse every API call?">
          <input type="hidden" name="csrf" value="<?= $h(csrf_token()) ?>"><input type="hidden" name="action" value="<?= connect_kill_switch() ? 'kill_off' : 'kill_on' ?>">
          <button class="btn btn-link btn-sm p-0 text-danger"><?= connect_kill_switch() ? 'Release kill switch' : 'Kill switch' ?></button></form>
        <?php endif; ?>
      <?php endif; ?>
    </div>
  </div>
  <div class="col-lg-8">
    <div class="card p-3 h-100">
      <h2 class="h6">Applications</h2>
      <?php if ($catalogError): ?>
        <div class="alert alert-danger small mb-0">The bundled application catalog failed verification and is not used: <?= $h($catalogError) ?></div>
      <?php elseif ($catalog): ?>
      <div class="row g-2">
        <?php
        // Only applications OPNManager can actually connect to: those that share an integration profile with it
        // and are allowed peers in the host kit (ClientSt0r, the hub). The rest of the MSPZero catalog is not shown here.
        $connectable = [];
        foreach ($catalog->profiles as $prof) {
            if (in_array(CONNECT_APP_TYPE, (array)($prof['applications'] ?? []), true)) {
                foreach ((array)$prof['applications'] as $aid) {
                    if ($aid !== CONNECT_APP_TYPE && isset($catalog->applications[$aid]) && in_array($aid, connect_allowed_peers(), true)) { $connectable[$aid] = $catalog->applications[$aid]; }
                }
            }
        }
        ?>
        <?php if (!$connectable): ?><p class="small text-muted mb-0">No application in the bundled catalog has an integration with OPNManager.</p><?php endif; ?>
        <?php foreach ($connectable as $app): $cs = $app['connect']['status']; ?>
        <div class="col-md-6">
          <div class="d-flex gap-2 align-items-start border rounded p-2 h-100">
            <span class="app-monogram d-inline-flex align-items-center justify-content-center rounded fw-bold text-white flex-shrink-0" style="background:<?= $h($app['icon']['color']) ?>"><?= $h($app['icon']['monogram']) ?></span>
            <div class="small">
              <div class="fw-semibold"><?= $h($app['display_name']) ?> <span class="status-badge tone-<?= $statusBadge[$cs] ?? 'secondary' ?>">Connect: <?= $h($cs) ?></span></div>
              <div class="text-muted"><?= $h($app['description']) ?></div>
              <?php if ($app['id'] === 'clientst0r' && $enabled && can('connect.manage')): ?>
                <button class="btn btn-sm btn-outline-primary mt-1" type="button" data-bs-toggle="collapse" data-bs-target="#pair-cs">Connect Clientst0r</button>
              <?php endif; ?>
            </div>
          </div>
        </div>
        <?php endforeach; ?>
      </div>
      <div class="small text-muted mt-2">Applications with an OPNManager integration, from catalog <?= $h($catalog->version) ?> (bundled, verified). Descriptions only: nothing here grants access.</div>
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
        <form method="post" class="border rounded p-2 vstack gap-2 mt-2">
          <input type="hidden" name="csrf" value="<?= $h(csrf_token()) ?>"><input type="hidden" name="action" value="qc_start">
          <div class="small"><strong>Or Quick Connect</strong> (no code): you are sent to Clientst0r to sign in and approve there, then brought back
            here. Both sides still compare the 8-digit code and approve.</div>
          <input name="peer_url" class="form-control form-control-sm" placeholder="https://clientst0r.example.com" required aria-label="Clientst0r address">
          <input name="egress" class="form-control form-control-sm font-monospace" placeholder="This server's outbound address as Clientst0r sees it, e.g. 203.0.113.10/32" required aria-label="Outbound address">
          <select name="offer[]" multiple class="form-select form-select-sm" size="3" aria-label="Customers to offer">
            <?php foreach ($customers as $cid => $cname): ?><option value="<?= (int)$cid ?>"><?= $h($cname) ?></option><?php endforeach; ?>
          </select>
          <button class="btn btn-outline-primary btn-sm">Quick Connect</button>
        </form>
      </div>
      <?php endif; ?>
    </div>
  </div>
</div>

<div class="card p-3 mt-3">
  <h2 class="h6">Connections</h2>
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
      <span class="status-badge tone-<?= $stateBadge[$c['state']] ?? 'secondary' ?>"><?= $h(str_replace('_', ' ', $c['state'])) ?></span>
      <span class="small text-muted"><?= $h($c['peer_origin']) ?> · <?= $h($c['role']) ?> · agit8or-connect/1<?= str_contains($c['negotiated_extensions'], CONNECT_PROFILE_EXTENSION) ? ' · ' . CONNECT_PROFILE : '' ?></span>
      <?php if ($c['sas']): ?><span class="small ms-auto">Pairing code compared: <code><?= $h($c['sas']) ?></code></span><?php endif; ?>
    </div>
    <div class="row small mt-1 g-2">
      <div class="col-md-4">Peer may: <?= $h($c['local_scopes_granted'] ?: '—') ?><br>We may: <?= $h($c['peer_scopes_granted'] ?: '—') ?></div>
      <div class="col-md-4">Last success: <?= $h($c['last_success_at'] ?? 'never') ?><br>Last event in / out: <?= $h($c['last_event_in_at'] ?? '—') ?> / <?= $h($c['last_event_out_at'] ?? '—') ?>
        <?php if ($c['last_error']): ?><br><span class="text-warning">Last error (<?= $h($c['last_error_at']) ?>): <?= $h($c['last_error']) ?></span><?php endif; ?></div>
      <div class="col-md-4">Outbound: <?= (int)($out['succeeded'] ?? 0) ?> sent, <?= (int)(($out['pending'] ?? 0) + ($out['retry'] ?? 0)) ?> pending, <?= (int)($out['dead'] ?? 0) ?> failed
        <br>Inbound: <?= (int)($in['processed'] ?? 0) ?> processed, <?= (int)($in['failed'] ?? 0) ?> failed, <?= (int)($in['ignored'] ?? 0) ?> ignored
        <br>Key: <?= $keyRows ? $h($keyRows[0]['state']) . ' since ' . date('Y-m-d', (int)$keyRows[0]['activated_at']) : '—' ?>
        <?php if ((int)($out['dead'] ?? 0) > 0 && can('connect.manage')): ?><form method="post" class="d-inline"><input type="hidden" name="csrf" value="<?= $h(csrf_token()) ?>"><input type="hidden" name="id" value="<?= $cid ?>"><button class="btn btn-link btn-sm p-0 ms-1" name="action" value="retry_deliveries">Retry failed</button></form><?php endif; ?></div>
    </div>
    <?php $hl = connect_health_summary($c); ?>
    <div class="row small mt-1 g-2">
      <div class="col-md-4">Customer mappings: <?= (int)$hl['grants'] ?> · Firewalls synchronised: <?= (int)$hl['firewalls'] ?><br>Customer directory links: <?= (int)$hl['links'] ?><?= $hl['conflicts'] ? ' · <span class="text-warning">' . (int)$hl['conflicts'] . ' conflict(s) at the last preview</span>' : '' ?></div>
      <div class="col-md-4">Peer version: <?= $h($c['peer_app_version'] ?: 'unknown') ?><br>Negotiated: <?= $h(implode(', ', $hl['extensions']) ?: 'none') ?></div>
      <div class="col-md-4">Peer certificate: <?php if ($hl['cert_days'] === null): ?><span class="text-muted">not checked yet (Test connection)</span><?php else: ?>
        <span class="<?= $hl['cert_days'] < 14 ? 'text-danger' : ($hl['cert_days'] < 30 ? 'text-warning' : '') ?>">expires in <?= (int)$hl['cert_days'] ?> days</span><?php endif; ?>
        <br>Last synchronisation: <?= $h($c['last_sync_at'] ?? 'never') ?></div>
    </div>
    <?php if ($c['state'] === 'awaiting_local_approval' && can('connect.approve')):
          $pp = db()->prepare("SELECT data FROM connect_pairing WHERE connection_id = ? ORDER BY id DESC LIMIT 1"); $pp->execute([$cid]);
          $proposed = (json_decode((string)$pp->fetchColumn(), true) ?: [])['proposed_tenants'] ?? []; ?>
      <form method="post" class="border-top mt-2 pt-2 small">
        <input type="hidden" name="csrf" value="<?= $h(csrf_token()) ?>"><input type="hidden" name="id" value="<?= $cid ?>">
        <p class="mb-1"><strong>Approve only if <code><?= $h($c['sas']) ?></code> matches the code shown in <?= $h($c['peer_display_name']) ?>.</strong></p>
        <div class="mb-1">Allow the peer to:
          <?php foreach (array_filter(explode(' ', $c['peer_requested_scopes'])) as $sc): $known = CONNECT_SCOPES[$sc] ?? null; ?>
            <label class="me-2"><input type="checkbox" name="scopes[]" value="<?= $h($sc) ?>" <?= $known && $known['available'] ? ($sc === 'customers:discover' ? '' : 'checked') : 'disabled' ?>> <?= $h($sc) ?><?= $known ? '' : ' (not offered here)' ?></label>
          <?php endforeach; ?>
        </div>
        <div class="mb-1">Customers it may name (the peer's id for each; leave empty to keep a customer unreachable):</div>
        <table class="table table-sm table-dark mb-2"><tbody>
        <?php
          require_once __DIR__ . '/inc/connect/mapping.php';
          $suggest = connect_mapping_suggestions($cid, is_array($proposed) ? $proposed : []);
          foreach ($customers as $cuid => $cname): $sg = $suggest[$cuid] ?? null; ?>
          <tr><td><?= $h($cname) ?></td><td><input name="map[<?= (int)$cuid ?>]" value="<?= $h($sg['tenant'] ?? '') ?>" class="form-control form-control-sm" placeholder="peer tenant id" aria-label="Peer tenant for <?= $h($cname) ?>"></td>
            <td class="text-muted"><?= $sg ? $h("suggested ({$sg['confidence']}): {$sg['reason']} - confirm") : '' ?></td></tr>
        <?php endforeach; ?>
        </tbody></table>
        <?php if ($proposed): ?><div class="mb-1 text-muted">Customers <?= $h($c['peer_display_name']) ?> offered: <?= $h(implode(', ', array_map(fn($p) => ($p['label'] ?? '') . ' (' . ($p['id'] ?? '') . ')', array_slice($proposed, 0, 30)))) ?></div><?php endif; ?>
        <table class="d-none"><tbody>
        </tbody></table>
        <button class="btn btn-success btn-sm" name="action" value="approve">Approve</button>
        <button class="btn btn-outline-danger btn-sm" name="action" value="reject">Reject</button>
      </form>
    <?php endif; ?>
    <?php if ($c['state'] === 'active'): ?>
      <details class="mt-2 small"><summary>Customer mapping (<?= count($grants) ?> mapped here, <?= count($peerGrants) ?> granted by the peer)</summary>
        <table class="table table-sm table-dark mb-1"><thead><tr><th scope="col">Customer</th><th scope="col">Peer's id</th><th scope="col">Peer granted us</th><th scope="col"><span class="visually-hidden">Actions</span></th></tr></thead><tbody>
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
    <?php if ($c['state'] === 'active'): require_once __DIR__ . '/inc/connect/sync.php';
          $accepts = json_decode((string)($c['peer_events'] ?? ''), true) ?: [];
          $profileOk = str_contains($c['negotiated_extensions'], CONNECT_PROFILE_EXTENSION);
          $ss = db()->prepare('SELECT kind, COUNT(*) n, SUM(last_error IS NOT NULL) errs, MAX(sent_at) last FROM connect_sync_state WHERE connection_id = ? GROUP BY kind');
          $ss->execute([$cid]); $syncRows = []; foreach ($ss->fetchAll(PDO::FETCH_ASSOC) as $sr) { $syncRows[$sr['kind']] = $sr; } ?>
      <details class="mt-2 small"><summary>Synchronisation (last run <?= $h($c['last_sync_at'] ?? 'never') ?>)</summary>
        <?php if (!$profileOk): ?><div class="text-warning">The <?= CONNECT_PROFILE ?> profile was not negotiated with this peer: nothing beyond alerts can be sent.</div><?php endif; ?>
        <form method="post" class="mt-1">
          <input type="hidden" name="csrf" value="<?= $h(csrf_token()) ?>"><input type="hidden" name="id" value="<?= $cid ?>">
          <table class="table table-sm table-dark mb-1"><thead><tr><th scope="col">Send</th><th scope="col">Peer accepts</th><th scope="col">Firewalls</th><th scope="col">Last sent</th><th scope="col">Errors</th></tr></thead><tbody>
          <?php foreach (CONNECT_SYNC_KINDS as $k => $type): $acc = in_array($type, $accepts, true); $sr = $syncRows[$k] ?? null; ?>
            <tr><td><label><input type="checkbox" name="sync_<?= $k ?>" value="1" <?= !empty($c["sync_{$k}"]) ? 'checked' : '' ?> <?= can('connect.manage') ? '' : 'disabled' ?>> <?= $h(ucfirst($k)) ?></label></td>
              <td><?= $acc ? 'yes' : '<span class="text-muted">no</span>' ?></td><td><?= (int)($sr['n'] ?? 0) ?></td><td><?= $h($sr['last'] ?? '—') ?></td><td><?= (int)($sr['errs'] ?? 0) ?></td></tr>
          <?php endforeach; ?></tbody></table>
          <div class="d-flex flex-wrap gap-2 align-items-center mb-1">
            <label>Health and VPN at most every <input type="number" name="sync_health_minutes" min="1" max="60" class="form-control form-control-sm d-inline-block w-auto" value="<?= (int)(($c['sync_health_seconds'] ?? 300) / 60) ?>" <?= can('connect.manage') ? '' : 'disabled' ?>> minutes unless connectivity changes</label>
            <label>Full reconciliation every <input type="number" name="sync_reconcile_hours" min="1" max="168" class="form-control form-control-sm d-inline-block w-auto" value="<?= (int)(($c['sync_reconcile_seconds'] ?? 86400) / 3600) ?>" <?= can('connect.manage') ? '' : 'disabled' ?>> hours</label>
          </div>
          <label><input type="checkbox" name="share_hardware" value="1" <?= !empty($c['share_hardware']) ? 'checked' : '' ?> <?= can('connect.manage') ? '' : 'disabled' ?>> Include model and serial number (OPNManager does not collect these yet: sent as unknown)</label>
          <div class="text-muted">Only customers the peer granted are synchronised. No configuration, credentials, keys or logs are ever sent. Unknown values are sent as unknown.</div>
          <?php if (can('connect.manage')): ?>
          <button class="btn btn-outline-light btn-sm mt-1" name="action" value="sync_settings">Save</button>
          <button class="btn btn-outline-light btn-sm mt-1" name="action" value="sync_now">Sync now</button>
          <?php endif; ?>
        </form>
      </details>
    <?php endif; ?>
    <?php if ($c['state'] === 'active'): require_once __DIR__ . '/inc/connect/routing.php'; $routes = connect_routes($cid); ?>
      <details class="mt-2 small" <?= $routes ? '' : 'open' ?>><summary>Alert routing (<?= count($routes) ?> rule<?= count($routes) === 1 ? '' : 's' ?>)</summary>
        <?php if (!$routes): ?><div class="text-warning">No routing rule sends to this connection yet: no alert is sent until one exists.</div><?php endif; ?>
        <ul class="mb-1"><?php foreach ($routes as $rt): ?><li><?= $h($rt['name']) ?><?= $rt['enabled'] ? '' : ' (disabled)' ?></li><?php endforeach; ?></ul>
        <?php if (can('connect.manage')): ?>
        <form method="post" class="d-flex flex-wrap gap-1 align-items-center"><input type="hidden" name="csrf" value="<?= $h(csrf_token()) ?>"><input type="hidden" name="id" value="<?= $cid ?>">
          <select name="template" class="form-select form-select-sm w-auto" aria-label="Routing template">
            <?php foreach (CONNECT_ROUTING_TEMPLATES as $key => $tpl): ?><option value="<?= $h($key) ?>" title="<?= $h($tpl['description']) ?>"><?= $h($tpl['label']) ?></option><?php endforeach; ?>
          </select>
          <select name="template_customer" class="form-select form-select-sm w-auto" aria-label="Limit to customer"><option value="0">All mapped customers</option>
            <?php foreach ($customers as $cuid => $cname): ?><option value="<?= (int)$cuid ?>"><?= $h($cname) ?></option><?php endforeach; ?></select>
          <button class="btn btn-outline-light btn-sm" name="action" value="routing_template">Add rule from template</button>
          <a class="btn btn-link btn-sm" href="/integration_routes.php">Edit rules</a>
        </form>
        <div class="text-muted mt-1">Only incidents are routed; blocked connections and individual log lines are never sent as tickets. Only mapped customers are sent.</div>
        <?php endif; ?>
      </details>
    <?php endif; ?>
    <?php if ($testFor === $cid && $testResult): ?>
      <ul class="small mt-2 mb-0"><?php foreach ($testResult as $step => $r): ?>
        <li><span class="status-badge tone-<?= $r['status'] === 'pass' ? 'success' : ($r['status'] === 'fail' ? 'danger' : 'secondary') ?>"><?= $h($r['status']) ?></span> <?= $h($step) ?>: <?= $h($r['detail']) ?></li>
      <?php endforeach; ?></ul>
    <?php endif; ?>
    <div class="d-flex flex-wrap gap-1 mt-2">
      <?php $btn = function (string $act, string $label, string $cls = 'outline-light', string $confirm = '') use ($h, $cid) {
          echo '<form method="post" class="d-inline"' . ($confirm ? ' data-confirm="' . $h($confirm) . '"' : '') . '><input type="hidden" name="csrf" value="' . $h(csrf_token()) . '"><input type="hidden" name="id" value="' . $cid . '"><input type="hidden" name="action" value="' . $h($act) . '"><button class="btn btn-' . $cls . ' btn-sm">' . $h($label) . '</button></form>';
      }; ?>
      <?php if ($c['state'] === 'awaiting_peer_approval' && can('connect.manage')) { $btn('poll', 'Check status'); } ?>
      <?php if ($c['state'] === 'active' && can('connect.manage')) { $btn('test', 'Test connection'); $btn('test_alert', 'Send test alert'); $btn('rotate', 'Rotate key'); $btn('suspend', 'Pause', 'outline-warning'); $btn('retry_inbound', 'Retry failed inbound'); } ?>
      <?php if (in_array($c['state'], ['active', 'suspended'], true)): ?><a class="btn btn-outline-light btn-sm" href="/connect_directory.php?id=<?= $cid ?>">Customer sync</a><?php endif; ?>
      <?php if ($c['state'] === 'suspended' && can('connect.manage')) { $btn('resume', 'Resume'); } ?>
      <?php if (!in_array($c['state'], ['revoked', 'rejected', 'expired'], true) && can('connect.revoke')) { if ($c['state'] === 'active') { $btn('disconnect', 'Disconnect', 'outline-danger', 'Disconnect? The other application is told, keys are wiped and it cannot be resumed.'); }
         $btn('revoke', 'Revoke', 'outline-danger', 'Revoke this connection here without contacting the other application? Keys are wiped and it cannot be resumed.'); } ?>
    </div>
  </div>
  <?php endforeach; ?>
</div>
<?php include __DIR__ . '/inc/footer.php'; ?>
