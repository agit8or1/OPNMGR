<?php
/**
 * VPN client setup (vpn.client_wizard): one wizard for a new remote-access client on any firewall.
 *
 *   1. firewall   only firewalls in the user's customer scope
 *   2. VPN type   only the remote-access servers that exist on that firewall (WireGuard, OpenVPN, IPsec IKEv2)
 *   3. client     the fields the existing add-client form of that type takes
 *
 * This page writes nothing. Step 3 posts to the existing action page (vpn_remote_access.php, vpn_openvpn.php,
 * vpn_ipsec_ra.php) with the same fields and CSRF token, plus return=wizard so its result page links back here; that
 * page checks the permission and scope again, publishes the revision and plans the deployment as before.
 */
require_once __DIR__ . '/inc/bootstrap.php';
require_once __DIR__ . '/inc/vpn/client_apps.php';
require_once __DIR__ . '/inc/vpn/remote_access.php';
require_once __DIR__ . '/inc/vpn/openvpn_remote_access.php';
require_once __DIR__ . '/inc/vpn/ipsec_remote_access.php';
require_permission('vpn.configure');

$h = fn($v) => htmlspecialchars((string)$v, ENT_QUOTES, 'UTF-8');
$fid = (int)($_GET['firewall_id'] ?? 0);
$type = (string)($_GET['type'] ?? '');
if (!isset(VPN_CLIENT_TYPES[$type])) {
    $type = '';
}
$fw = null;
$notice = null;
if ($fid > 0) {
    require_firewall_scope($fid);
    $fw = platform_firewall($fid);
    if (!$fw) {
        http_response_code(404);
        $notice = 'Firewall not found.';
        $fid = 0;
        $type = '';
    }
}

// Step 1: the firewalls this user may see.
[$sw, $sp] = scope_sql('f.customer_id');
$q = db()->prepare("SELECT f.id, f.hostname, c.name AS customer_name FROM firewalls f LEFT JOIN customers c ON c.id = f.customer_id
                     WHERE {$sw} ORDER BY c.name IS NULL, c.name, f.hostname");
$q->execute($sp);
$firewalls = $q->fetchAll(PDO::FETCH_ASSOC);

// Step 2: the remote-access servers that exist on the chosen firewall, each with its status.
$servers = [];
if ($fw) {
    $state = function (?array $dep): array {
        if (!$dep) {
            return ['No deployment yet', 'neutral'];
        }
        $s = (string)($dep['target_status'] ?: $dep['status']);
        if (in_array($s, ['planned', 'blocked', 'stale'], true)) {
            return ['Not applied yet', 'warning'];
        }
        if ($s === 'succeeded') {
            return ['Applied', 'success'];
        }
        return [ucfirst(str_replace('_', ' ', $s)), in_array($s, ['failed', 'rolled_back'], true) ? 'danger' : 'neutral'];
    };
    $probe = function (callable $fn) {
        try {
            return $fn();
        } catch (Throwable $e) {
            return null;   // table missing before its migration: no server
        }
    };
    if ($srv = $probe(fn() => vpn_ra_server($fid))) {
        $servers['wireguard'] = ['name' => $srv['name'], 'where' => $srv['endpoint_host'] . ':' . (int)$srv['listen_port'],
            'clients' => count(vpn_ra_clients((int)$srv['id'])), 'noun' => 'client', 'state' => $state(vpn_ra_last_deployment($srv))];
    }
    if ($srv = $probe(fn() => vpn_ovpn_server($fid))) {
        $servers['openvpn'] = ['name' => $srv['name'], 'where' => strtoupper((string)$srv['protocol']) . ' ' . $srv['endpoint_host'] . ':' . (int)$srv['listen_port'],
            'clients' => count(vpn_ovpn_clients((int)$srv['id'])), 'noun' => 'client', 'state' => $state(vpn_ovpn_last_deployment($srv))];
    }
    if ($srv = $probe(fn() => vpn_ipsec_ra_server($fid))) {
        $servers['ipsec'] = ['name' => $srv['name'], 'where' => (string)$srv['endpoint_host'],
            'clients' => count(vpn_ipsec_ra_users((int)$srv['id'])), 'noun' => 'user', 'state' => $state(vpn_ipsec_ra_last_deployment($srv))];
    }
}
if ($type !== '' && !isset($servers[$type])) {
    $type = '';
}
$step = !$fw ? 1 : ($type === '' ? 2 : 3);

// Step 3: where the form goes. The fields are those of the add-client form on the firewall's VPN tab.
$targets = [
    'wireguard' => ['action_url' => '/vpn_remote_access.php', 'action' => 'add_client', 'button' => 'Add client'],
    'openvpn'   => ['action_url' => '/vpn_openvpn.php', 'action' => 'add_client', 'button' => 'Add client'],
    'ipsec'     => ['action_url' => '/vpn_ipsec_ra.php', 'action' => 'add_user', 'button' => 'Add user'],
];
$self = fn(array $p) => '/vpn_clients.php' . ($p ? '?' . http_build_query($p) : '');

$page_title = 'VPN client setup';
include __DIR__ . '/inc/header.php';
?>
<link rel="stylesheet" href="/assets/css/pages/vpn_clients.css?v=<?= rawurlencode(APP_VERSION) ?>">
<div class="page-header">
  <h1>VPN client setup</h1>
  <div class="page-actions"><a class="btn btn-secondary" href="/vpn_topology.php"><i class="fas fa-diagram-project" aria-hidden="true"></i>VPN topology</a></div>
  <p class="page-description">Add a person's VPN access on a firewall and get their configuration. Servers are set up on each firewall's VPN tab.</p>
</div>
<?php if ($notice !== null): ?><div class="alert alert-danger" role="alert"><?= $h($notice) ?></div><?php endif; ?>

<ol class="wizard-steps" aria-label="Steps">
  <?php foreach ([1 => 'Firewall', 2 => 'VPN type', 3 => 'Client'] as $n => $label): ?>
  <li class="<?= $n < $step ? 'is-done' : '' ?>"<?= $n === $step ? ' aria-current="step"' : '' ?>><?= $h($label) ?></li>
  <?php endforeach; ?>
</ol>

<section class="card mb-3" aria-labelledby="wiz-fw-title">
  <div class="card-body">
    <h2 class="section-title" id="wiz-fw-title">1. Firewall</h2>
    <?php if (!$firewalls): ?>
      <div class="empty-state">No firewalls you can manage.</div>
    <?php else: ?>
    <form method="get" action="/vpn_clients.php" class="row g-2 align-items-end content-narrow" id="wiz-fw-form">
      <div class="col-md-8"><label class="form-label" for="wiz-fw">Firewall</label>
        <select class="form-select" id="wiz-fw" name="firewall_id" required>
          <option value="">Choose a firewall</option>
          <?php foreach ($firewalls as $f): ?>
          <option value="<?= (int)$f['id'] ?>"<?= (int)$f['id'] === $fid ? ' selected' : '' ?>><?= $h($f['hostname']) ?><?= $f['customer_name'] !== null ? ' · ' . $h($f['customer_name']) : '' ?></option>
          <?php endforeach; ?>
        </select></div>
      <div class="col-md-auto"><button class="btn <?= $step === 1 ? 'btn-primary' : 'btn-secondary' ?>"><?= $step === 1 ? 'Next' : 'Change' ?></button></div>
    </form>
    <?php endif; ?>
  </div>
</section>

<?php if ($fw): ?>
<section class="card mb-3" aria-labelledby="wiz-type-title">
  <div class="card-body">
    <h2 class="section-title" id="wiz-type-title">2. VPN type on <?= $h($fw['hostname']) ?></h2>
    <?php if (!$servers): ?>
      <div class="empty-state" id="wiz-no-server">
        <div class="empty-title">No remote-access server on this firewall</div>
        <div>Set one up on the firewall's VPN tab first (WireGuard, OpenVPN or IPsec IKEv2).</div>
        <a class="btn btn-primary mt-2" href="/firewall_details.php?id=<?= $fid ?>#vpn"><i class="fas fa-arrow-right" aria-hidden="true"></i>Open the VPN tab</a>
      </div>
    <?php else: ?>
      <div class="list-group content-narrow" id="wiz-servers">
        <?php foreach ($servers as $t => $s): [$sl, $tone] = $s['state']; ?>
        <a class="list-group-item list-group-item-action d-flex flex-wrap justify-content-between align-items-center gap-2<?= $t === $type ? ' active' : '' ?>"
           href="<?= $h($self(['firewall_id' => $fid, 'type' => $t])) ?>" data-vpn-type="<?= $h($t) ?>"<?= $t === $type ? ' aria-current="true"' : '' ?>>
          <span><span class="fw-medium"><?= $h(VPN_CLIENT_TYPES[$t]) ?></span> · <?= $h($s['name']) ?>
            <span class="d-block small font-monospace"><?= $h($s['where']) ?></span></span>
          <span class="d-flex gap-2 align-items-center">
            <span class="small"><?= (int)$s['clients'] ?> <?= $s['noun'] ?><?= $s['clients'] === 1 ? '' : 's' ?></span>
            <span class="status-badge tone-<?= $h($tone) ?>"><?= $h($sl) ?></span>
          </span>
        </a>
        <?php endforeach; ?>
      </div>
      <?php if (count($servers) < count(VPN_CLIENT_TYPES)): ?>
      <p class="small text-muted mt-2 mb-0">Other types are set up on the <a href="/firewall_details.php?id=<?= $fid ?>#vpn">firewall's VPN tab</a>.</p>
      <?php endif; ?>
    <?php endif; ?>
  </div>
</section>
<?php endif; ?>

<?php if ($step === 3): $tg = $targets[$type]; $csrf = csrf_token(); ?>
<section class="card mb-3" aria-labelledby="wiz-client-title">
  <div class="card-body">
    <h2 class="section-title" id="wiz-client-title">3. New <?= $h(VPN_CLIENT_TYPES[$type]) ?> <?= $type === 'ipsec' ? 'user' : 'client' ?></h2>
    <form method="post" action="<?= $h($tg['action_url']) ?>" class="row g-3 align-items-end content-narrow" id="wiz-client-form">
      <input type="hidden" name="csrf" value="<?= $h($csrf) ?>"><input type="hidden" name="firewall_id" value="<?= $fid ?>">
      <input type="hidden" name="action" value="<?= $h($tg['action']) ?>"><input type="hidden" name="return" value="wizard">
      <?php if ($type === 'ipsec'): ?>
      <div class="col-md-5"><label class="form-label" for="wiz-user">User name</label>
        <input class="form-control" id="wiz-user" name="username" maxlength="64" required pattern="[A-Za-z0-9][A-Za-z0-9._@\-]{0,63}" placeholder="e.g. alice"></div>
      <?php else: ?>
      <div class="col-md-5"><label class="form-label" for="wiz-name">Client name</label>
        <input class="form-control" id="wiz-name" name="name" maxlength="64" required placeholder="e.g. Alice laptop"></div>
      <?php endif; ?>
      <div class="col-md-4"><label class="form-label" for="wiz-owner">Belongs to</label>
        <input class="form-control" id="wiz-owner" name="owner" maxlength="128" placeholder="optional"></div>
      <?php if ($type === 'openvpn'): ?>
      <div class="col-md-3"><label class="form-label" for="wiz-exp">Expires</label>
        <input class="form-control" id="wiz-exp" name="expires" type="date" min="<?= date('Y-m-d') ?>">
        <div class="form-text">Empty: <?= (int)VPN_OVPN_CLIENT_DAYS ?> days.</div></div>
      <?php endif; ?>
      <div class="col-12"><button class="btn btn-primary"><i class="fas fa-user-plus" aria-hidden="true"></i><?= $h($tg['button']) ?></button>
        <span class="small text-muted ms-2"><?= $type === 'ipsec' ? 'A password is generated and shown once.' : 'The configuration is shown once, for download.' ?>
          The change is planned; it reaches the firewall after approval.</span></div>
    </form>
    <hr>
    <?= vpn_client_apps_html($type) ?>
  </div>
</section>
<?php endif; ?>

<?php if ($step !== 3): ?>
<section class="card" aria-labelledby="wiz-apps-title">
  <div class="card-body">
    <h2 class="section-title" id="wiz-apps-title">Client apps</h2>
    <p class="small text-muted">Official downloads for the people who connect.</p>
    <div class="row g-4">
      <?php foreach (array_keys(VPN_CLIENT_TYPES) as $t): ?>
      <div class="col-md-4"><?= vpn_client_apps_html($t) ?></div>
      <?php endforeach; ?>
    </div>
  </div>
</section>
<?php endif; ?>
<?php include __DIR__ . '/inc/footer.php'; ?>
