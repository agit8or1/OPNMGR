<?php
/**
 * VPN client setup (vpn.client_wizard): one wizard for a new remote-access client on any firewall.
 *
 *   1. firewall   only firewalls in the user's customer scope
 *   2. VPN        every VPN configured on that firewall, by type (inc/vpn/wizard.php, 3.127.0): OPNManager's remote-access
 *                 servers and WireGuard instances made by hand on it take a client; the others (site-to-site links,
 *                 hand-made OpenVPN and IPsec servers, disabled instances) are listed with the reason; a type with
 *                 nothing configured says so and links to the firewall's VPN tab
 *   3. client     the fields the existing add-client form of that type takes
 *
 * This page writes nothing. Step 3 posts to the existing action page (vpn_remote_access.php, vpn_openvpn.php,
 * vpn_ipsec_ra.php) with the same fields and CSRF token, plus return=wizard so its result page links back here; that
 * page checks the permission and scope again, publishes the revision and plans the deployment as before. A client of a
 * hand-made instance posts to vpn_hand_made_client.php (a wireguard_peer_add revision of the firewall's hand-made template).
 */
require_once __DIR__ . '/inc/bootstrap.php';
require_once __DIR__ . '/inc/vpn/client_apps.php';
require_once __DIR__ . '/inc/vpn/remote_access.php';
require_once __DIR__ . '/inc/vpn/openvpn_remote_access.php';
require_once __DIR__ . '/inc/vpn/ipsec_remote_access.php';
require_once __DIR__ . '/inc/vpn/hand_made.php';
require_once __DIR__ . '/inc/vpn/wizard.php';
require_once __DIR__ . '/inc/vpn/hand_made_users.php';
require_permission('vpn.configure');

$h = fn($v) => htmlspecialchars((string)$v, ENT_QUOTES, 'UTF-8');
$fid = (int)($_GET['firewall_id'] ?? 0);
$type = (string)($_GET['type'] ?? '');
// A server type, or '<wg|ovpn|ipsec>:<uuid>' for a server made by hand on the firewall.
if (!isset(VPN_CLIENT_TYPES[$type]) && !preg_match('/^(wg|ovpn|ipsec):[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i', $type)) {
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
$handMade = ['ok' => false, 'error' => '', 'instances' => [], 'others' => [], 'site_to_site_skipped' => 0, 'lan_networks' => []];
$inventory = ['wireguard' => [], 'openvpn' => [], 'ipsec' => [], 'error' => null];
$hmu = ['ok' => false, 'error' => '', 'ipsec' => [], 'openvpn' => [], 'managed_openvpn_ids' => []];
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
        $servers['wireguard'] = ['kind' => 'wireguard', 'config_uuid' => policy_uuid((int)$srv['template_id'], 'wg_ra'), 'name' => $srv['name'], 'where' => $srv['endpoint_host'] . ':' . (int)$srv['listen_port'],
            'clients' => count(vpn_ra_clients((int)$srv['id'])), 'noun' => 'client', 'state' => $state(vpn_ra_last_deployment($srv))];
    }
    if ($srv = $probe(fn() => vpn_ovpn_server($fid))) {
        $servers['openvpn'] = ['kind' => 'openvpn', 'name' => $srv['name'], 'where' => strtoupper((string)$srv['protocol']) . ' ' . $srv['endpoint_host'] . ':' . (int)$srv['listen_port'],
            'clients' => count(vpn_ovpn_clients((int)$srv['id'])), 'noun' => 'client', 'state' => $state(vpn_ovpn_last_deployment($srv))];
    }
    if ($srv = $probe(fn() => vpn_ipsec_ra_server($fid))) {
        $servers['ipsec'] = ['kind' => 'ipsec', 'name' => $srv['name'], 'where' => (string)$srv['endpoint_host'],
            'clients' => count(vpn_ipsec_ra_users((int)$srv['id'])), 'noun' => 'user', 'state' => $state(vpn_ipsec_ra_last_deployment($srv))];
    }
    // WireGuard instances made by hand on the firewall (OPNsense, from the newest backup).
    $handMade = $probe(fn() => vpn_hm_instances($fw)) ?? $handMade;
    foreach ($handMade['instances'] as $i) {
        $servers['wg:' . $i['uuid']] = ['kind' => 'wireguard', 'name' => $i['name'], 'instance' => $i,
            'where' => 'port ' . $i['port'] . ($i['pool'] ? ' · ' . $i['pool'] : ''), 'clients' => $i['peer_count'], 'noun' => 'peer',
            'state' => ['Set up on the firewall', 'neutral']];
    }
    // OpenVPN and IPsec remote-access servers made by hand, where users can be added.
    $hmu = $probe(fn() => vpn_hmu_servers($fw)) ?? $hmu;
    foreach (['openvpn' => 'ovpn', 'ipsec' => 'ipsec'] as $k => $prefix) {
        foreach ($hmu[$k] as $hs) {
            if ($hs['ok']) {
                $servers[$prefix . ':' . $hs['ref']] = ['kind' => $k, 'name' => $hs['name'], 'hmu' => $hs, 'where' => '', 'clients' => 0, 'noun' => 'user',
                                                         'state' => ['Set up on the firewall', 'neutral']];
            }
        }
    }
}
if ($fw) {
    $inventory = vpn_wizard_inventory($fw, array_filter($servers, fn($k) => isset(VPN_CLIENT_TYPES[$k]), ARRAY_FILTER_USE_KEY), $handMade, $hmu);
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
    'hand_made' => ['action_url' => '/vpn_hand_made_client.php', 'action' => 'add_client', 'button' => 'Add client'],
    'hand_made_user' => ['action_url' => '/vpn_hand_made_user.php', 'action' => 'add_user', 'button' => 'Add user'],
];
$hm = $type !== '' ? ($servers[$type]['instance'] ?? null) : null;
$hmuSel = $type !== '' ? ($servers[$type]['hmu'] ?? null) : null;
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
  <?php foreach ([1 => 'Firewall', 2 => 'VPN', 3 => 'Client'] as $n => $label): ?>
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
    <h2 class="section-title" id="wiz-type-title">2. VPN on <?= $h($fw['hostname']) ?></h2>
    <?php $anyVpn = $inventory['wireguard'] || $inventory['openvpn'] || $inventory['ipsec']; ?>
    <?php if (!$anyVpn): ?>
      <div class="empty-state" id="wiz-no-server">
        <div class="empty-title">No VPN is configured on this firewall yet</div>
        <div>Neither its newest configuration backup nor its agent reports a WireGuard, OpenVPN or IPsec VPN. Set up remote access on the firewall's VPN tab first.
          <?php if (!empty($inventory['error'])): ?><span class="d-block small text-muted"><?= $h($inventory['error']) ?></span><?php endif; ?>
          <?php if (empty($handMade['ok']) && !empty($handMade['error'])): ?><span class="d-block small text-muted"><?= $h($handMade['error']) ?></span><?php endif; ?></div>
        <a class="btn btn-primary mt-2" href="/firewall_details.php?id=<?= $fid ?>#vpn"><i class="fas fa-arrow-right" aria-hidden="true"></i>Open the VPN tab</a>
      </div>
    <?php else: ?>
      <p class="small text-muted">Every VPN configured on this firewall, by type. Pick one marked <strong>Add a client</strong>; the others say why clients are not added to them here.</p>
      <div class="vstack gap-3 content-narrow" id="wiz-servers">
      <?php foreach (VPN_CLIENT_TYPES as $kindKey => $kindLabel): $rows = $inventory[$kindKey]; ?>
        <div data-vpn-kind="<?= $h($kindKey) ?>">
          <h3 class="h6 mb-2"><?= $h($kindLabel) ?></h3>
          <?php if (!$rows): ?>
            <div class="small text-muted border rounded p-2" data-not-configured="<?= $h($kindKey) ?>">Not configured on this firewall yet.
              <a href="/firewall_details.php?id=<?= $fid ?>#vpn">Set up <?= $h($kindLabel) ?> remote access on the VPN tab</a>.</div>
          <?php else: ?>
          <div class="list-group">
            <?php foreach ($rows as $r): [$sl, $tone] = $r['state']; ?>
            <?php if ($r['key'] !== null): ?>
            <a class="list-group-item list-group-item-action d-flex flex-wrap justify-content-between align-items-center gap-2<?= $r['key'] === $type ? ' active' : '' ?>"
               href="<?= $h($self(['firewall_id' => $fid, 'type' => $r['key']])) ?>" data-vpn-type="<?= $h($r['key']) ?>"<?= $r['key'] === $type ? ' aria-current="true"' : '' ?>>
              <span><span class="fw-medium"><?= $h($r['name']) ?></span><?= $r['note'] !== '' ? ' <span class="small">· ' . $h($r['note']) . '</span>' : '' ?>
                <span class="d-block small font-monospace"><?= $h($r['where']) ?></span></span>
              <span class="d-flex gap-2 align-items-center">
                <span class="small"><?= $h($r['detail']) ?></span>
                <span class="status-badge tone-<?= $h($tone) ?><?= $sl === 'Not applied yet' ? ' status-pulse' : '' ?>"><?= $h($sl) ?></span>
                <span class="btn btn-sm btn-primary"><i class="fas fa-user-plus" aria-hidden="true"></i>Add a client</span>
              </span>
            </a>
            <?php else: ?>
            <div class="list-group-item d-flex flex-wrap justify-content-between align-items-center gap-2" data-vpn-listed="<?= $h($kindKey) ?>">
              <span><span class="fw-medium"><?= $h($r['name']) ?></span>
                <?php if ($r['where'] !== ''): ?><span class="d-block small font-monospace"><?= $h($r['where']) ?></span><?php endif; ?>
                <span class="d-block small text-muted"><?= $h($r['note']) ?></span></span>
              <span class="d-flex gap-2 align-items-center">
                <span class="small"><?= $h($r['detail']) ?></span>
                <span class="status-badge tone-<?= $h($tone) ?>"><?= $h($sl) ?></span>
              </span>
            </div>
            <?php endif; ?>
            <?php endforeach; ?>
          </div>
          <?php if (!array_filter(array_column($rows, 'key'))): ?>
            <div class="small text-muted mt-1" data-no-client-server="<?= $h($kindKey) ?>">No <?= $h($kindLabel) ?> server here takes clients from OPNManager.
              <a href="/firewall_details.php?id=<?= $fid ?>#vpn">Set up <?= $h($kindLabel) ?> remote access on the VPN tab</a>.</div>
          <?php endif; ?>
          <?php endif; ?>
        </div>
      <?php endforeach; ?>
      </div>
    <?php endif; ?>
  </div>
</section>
<?php endif; ?>

<?php if ($step === 3 && $hm): $tg = $targets['hand_made']; $csrf = csrf_token(); ?>
<section class="card mb-3" aria-labelledby="wiz-client-title">
  <div class="card-body">
    <h2 class="section-title" id="wiz-client-title">3. New WireGuard client on <?= $h($hm['name']) ?></h2>
    <p class="small text-muted content-narrow">This instance was set up by hand on the firewall. OPNManager adds one peer to it with new keys and leaves the
      instance, its other peers, rules and NAT as they are.</p>
    <form method="post" action="<?= $h($tg['action_url']) ?>" class="row g-3 align-items-end content-narrow" id="wiz-client-form">
      <input type="hidden" name="csrf" value="<?= $h($csrf) ?>"><input type="hidden" name="firewall_id" value="<?= $fid ?>">
      <input type="hidden" name="action" value="<?= $h($tg['action']) ?>"><input type="hidden" name="instance" value="<?= $h($hm['uuid']) ?>">
      <div class="col-md-6"><label class="form-label" for="wiz-name">Client name</label>
        <input class="form-control" id="wiz-name" name="name" maxlength="64" required pattern="[0-9A-Za-z._\-]{1,64}" placeholder="e.g. alice-laptop">
        <div class="form-text">Letters, digits, ".", "_" and "-" (no spaces).</div></div>
      <div class="col-md-6"><label class="form-label" for="wiz-addr">Tunnel address</label>
        <input class="form-control font-monospace" id="wiz-addr" name="address" value="<?= $h((string)$hm['next_address']) ?>" required>
        <div class="form-text">The next free address<?= $hm['pool'] ? ' in ' . $h($hm['pool']) : '' ?>.</div></div>
      <div class="col-md-8"><label class="form-label" for="wiz-endpoint">Endpoint</label>
        <input class="form-control" id="wiz-endpoint" name="endpoint" value="<?= $h($fw['hostname']) ?>" required>
        <div class="form-text">The address clients connect to, on port <?= (int)$hm['port'] ?>.</div></div>
      <div class="col-md-4"><label class="form-label" for="wiz-dns">DNS</label>
        <input class="form-control font-monospace" id="wiz-dns" name="dns" value="<?= $h($hm['peer_dns']) ?>" placeholder="optional"></div>
      <div class="col-12"><span class="form-label d-block">Traffic through the tunnel</span>
        <div class="form-check"><input class="form-check-input" type="radio" name="access" id="wiz-full" value="full" checked>
          <label class="form-check-label" for="wiz-full">All traffic</label></div>
        <div class="form-check"><input class="form-check-input" type="radio" name="access" id="wiz-split" value="split">
          <label class="form-check-label" for="wiz-split">Only the firewall's networks
            <span class="small text-muted font-monospace">(<?= $h(implode(', ', array_merge($hm['pool'] ? [$hm['pool']] : [], $handMade['lan_networks']))) ?>)</span></label></div></div>
      <div class="col-12"><button class="btn btn-primary"><i class="fas fa-user-plus" aria-hidden="true"></i><?= $h($tg['button']) ?></button>
        <span class="small text-muted ms-2">The configuration is shown once, for download. The change is planned; it reaches the firewall after approval.</span></div>
    </form>
    <hr>
    <?= vpn_client_apps_html('wireguard') ?>
  </div>
</section>
<?php elseif ($step === 3 && $hmuSel): $tg = $targets['hand_made_user']; $csrf = csrf_token(); $ukind = $servers[$type]['kind']; ?>
<section class="card mb-3" aria-labelledby="wiz-client-title">
  <div class="card-body">
    <h2 class="section-title" id="wiz-client-title">3. New <?= $h(VPN_CLIENT_TYPES[$ukind]) ?> user on <?= $h($hmuSel['name']) ?></h2>
    <p class="small text-muted content-narrow">This server was set up by hand on the firewall. <?php if ($ukind === 'ipsec'): ?>OPNManager adds one EAP user
      (user name and password) to the firewall's pre-shared keys; the user can sign in to every IPsec connection there that uses EAP-MSCHAPv2.<?php else: ?>OPNManager adds
      <?= $hmuSel['needs_cert'] ? 'a client certificate signed by the server\'s certificate authority' : '' ?><?= $hmuSel['needs_cert'] && $hmuSel['local_user'] ? ' and ' : '' ?><?= $hmuSel['local_user'] ? 'a local user with no privileges and no shell' : '' ?>,
      and gives you the profile.<?php endif; ?> The server, its rules and other users stay as they are.</p>
    <form method="post" action="<?= $h($tg['action_url']) ?>" class="row g-3 align-items-end content-narrow" id="wiz-client-form">
      <input type="hidden" name="csrf" value="<?= $h($csrf) ?>"><input type="hidden" name="firewall_id" value="<?= $fid ?>">
      <input type="hidden" name="action" value="<?= $h($tg['action']) ?>"><input type="hidden" name="kind" value="<?= $h($ukind) ?>">
      <input type="hidden" name="server" value="<?= $h($hmuSel['ref']) ?>">
      <div class="col-md-6"><label class="form-label" for="wiz-user">User name</label>
        <input class="form-control" id="wiz-user" name="username" maxlength="32" required pattern="[A-Za-z0-9][A-Za-z0-9._@\-]{0,31}" placeholder="e.g. alice"></div>
      <div class="col-md-6"><label class="form-label" for="wiz-endpoint">Server address</label>
        <input class="form-control" id="wiz-endpoint" name="endpoint" value="<?= $h($fw['hostname']) ?>" required>
        <div class="form-text">The address clients connect to.</div></div>
      <div class="col-12"><button class="btn btn-primary"><i class="fas fa-user-plus" aria-hidden="true"></i><?= $h($tg['button']) ?></button>
        <span class="small text-muted ms-2"><?= $ukind === 'ipsec' ? 'A password is generated and shown once with the client settings.' : 'The profile is shown once, for download.' ?>
          The change is planned; it reaches the firewall after approval.</span></div>
    </form>
    <hr>
    <?= vpn_client_apps_html($ukind) ?>
  </div>
</section>
<?php elseif ($step === 3): $tg = $targets[$type]; $csrf = csrf_token(); ?>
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
