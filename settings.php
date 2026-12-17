<?php
require_once __DIR__ . '/inc/bootstrap.php';
require_once __DIR__ . '/inc/agent_package.php';
require_once __DIR__ . '/inc/pfsense_agent_package.php';
// ai_enabled() lives here; without it the AI card's status guard is always false
// and the card would report "Disabled" on an installation where AI is on.
require_once __DIR__ . '/inc/ai_redaction.php';
require_once __DIR__ . '/inc/secrets.php';
require_once __DIR__ . '/inc/agent_rollout.php';
requireLogin();
requireAdmin();

$notice = '';

// Check for notice in URL parameter (from redirects)
if (!empty($_GET['notice'])) {
  $notice = $_GET['notice'];
}

// load settings
// decrypt_settings_map() transparently decrypts the credential entries;
// legacy plaintext values pass through unchanged.
$rows = decrypt_settings_map(db()->query('SELECT name, value FROM settings')->fetchAll(PDO::FETCH_KEY_PAIR));
// ?: rather than ??, so a setting saved as an empty string falls back too.
$manager_fqdn = ($rows['manager_fqdn'] ?? '') ?: opnmgr_server_host();
$acme_domain = $rows['acme_domain'] ?? '';
$acme_email = $rows['acme_email'] ?? '';
$smtp_host = $rows['smtp_host'] ?? '';
$smtp_port = $rows['smtp_port'] ?? '587';
$smtp_username = $rows['smtp_username'] ?? '';
$smtp_password = $rows['smtp_password'] ?? '';
$smtp_encryption = $rows['smtp_encryption'] ?? 'tls';
$proxy_port_start = $rows['proxy_port_start'] ?? '8100';
$proxy_port_end = $rows['proxy_port_end'] ?? '8199';
// Retention is expressed in days and enforced by cron/prune_backups.php. The
// pre-3.20.0 UI offered months or a backup count, but nothing ever read either
// setting, so no backup was pruned. Any months value is carried over here.
$backup_retention_days = $rows['backup_retention_days']
    ?? (isset($rows['backup_retention_months']) ? (string)((int)$rows['backup_retention_months'] * 30) : '90');
$backup_retention_min_keep = $rows['backup_retention_min_keep'] ?? '3';

// helpers
// save_setting() lives in inc/secrets.php, where it records the change.

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
  if (!csrf_verify($_POST['csrf'] ?? '')) { $notice = 'Bad CSRF'; }
  else {
    // Agent updates: whether a newly published agent deploys itself.
    //
    // The staged gate exists because publishing an agent used to mean changing
    // every firewall within two minutes with no step in between. Turning this on
    // restores that deliberately, for an operator who would rather their agents
    // kept themselves current than be asked each time.
    if (!empty($_POST['save_agent_updates'])) {
      if (!function_exists('can') || can('system.maintenance')) {
        agent_rollout_set_auto_promote(!empty($_POST['agent_auto_promote']));
        $notice = !empty($_POST['agent_auto_promote'])
          ? 'Agent auto-update enabled. A newly published agent version will deploy to the whole fleet.'
          : 'Agent auto-update disabled. New versions are held until promoted.';
      } else {
        $notice = 'You do not have permission to change agent updates.';
      }
    }

    // Security policy (3.80.1). These three had no control anywhere: changing
    // them meant editing the settings table by hand.
    if (!empty($_POST['save_security_policy'])) {
      if (function_exists('can') && can('security.manage')) {
        $claim = (int)($_POST['agent_claim_window_hours'] ?? 24);
        $rawMode = (string)($_POST['raw_command_mode'] ?? 'off');
        if ($claim < 0 || $claim > 720) {
          $notice = 'Enrolment claim window must be between 0 and 720 hours.';
        } elseif (!in_array($rawMode, ['off', 'approved', 'any'], true)) {
          $notice = 'Unknown raw command mode.';
        } else {
          // raw_command_mode decides (3.83.0); raw_command_enabled is kept in
          // step for anything that still reads the older switch.
          save_setting('raw_command_mode', $rawMode);
          save_setting('raw_command_enabled', $rawMode === 'off' ? '0' : '1');
          save_setting('require_mfa_for_admins', !empty($_POST['require_mfa_for_admins']) ? '1' : '0');
          save_setting('agent_claim_window_hours', (string)$claim);
          header('Location: /settings.php?notice=' . urlencode('Security policy saved.'));
          exit;
        }
      } else {
        $notice = 'You do not have permission to change the security policy.';
      }
    }

    // Management server location on the map (3.100.2)
    if (!empty($_POST['save_server_location'])) {
      require_once __DIR__ . '/inc/firewall_location.php';
      $slr = server_location_save((string)($_POST['server_location_mode'] ?? ''), (int)($_POST['server_location_site_id'] ?? 0),
                                  (string)($_POST['server_location_address'] ?? ''), trim((string)($_POST['server_location_lat'] ?? '')),
                                  trim((string)($_POST['server_location_lon'] ?? '')));
      $notice = $slr['ok'] ? 'Management server location saved.' : 'Location not saved: ' . $slr['error'];
    }

    // IP geolocation provider (deferred review): off by default; https needs an ip-api.com key; plain http is an opt-in.
    if (!empty($_POST['save_geoip'])) {
      require_once __DIR__ . '/inc/geoip.php';
      $gr = geoip_settings_save((string)($_POST['geoip_lookup_mode'] ?? 'off'), (string)($_POST['geoip_ipapi_key'] ?? ''));
      $notice = $gr['ok'] ? 'IP geolocation saved.' : 'IP geolocation not saved: ' . $gr['error'];
    }

    // Two-person approval for policy deployments (3.104.0)
    if (!empty($_POST['save_two_person'])) {
      require_once __DIR__ . '/inc/policy/policy.php';
      $tpr = policy_two_person_set((string)($_POST['two_person_mode'] ?? ''));
      $notice = $tpr['ok'] ? 'Change approval saved.' : 'Change approval not saved: ' . $tpr['error'];
    }

    // Dashboard map tiles (3.103.0; modes, reset and OpenStreetMap policy compliance 3.103.2)
    if (!empty($_POST['save_map_tiles']) || !empty($_POST['reset_map_tiles'])) {
      require_once __DIR__ . '/inc/dashboard/map_tiles.php';
      $mtr = !empty($_POST['reset_map_tiles'])
        ? dashboard_map_tiles_save('osm')
        : dashboard_map_tiles_save((string)($_POST['map_tile_mode'] ?? ''), (string)($_POST['map_tile_url'] ?? ''), (string)($_POST['map_tile_attribution'] ?? ''));
      $notice = $mtr['ok'] ? (!empty($_POST['reset_map_tiles']) ? 'Map tiles reset to OpenStreetMap.' : 'Map tiles saved.') : 'Map tiles not saved: ' . $mtr['error'];
    }

    // General Settings (Timezone and FQDN)
    if (!empty($_POST['save_general'])) {
      $timezone = trim($_POST['timezone'] ?? 'UTC');
      $manager_fqdn_input = trim($_POST['manager_fqdn'] ?? '');

      $errors = [];

      // Validate timezone
      if (!in_array($timezone, timezone_identifiers_list())) {
        $errors[] = 'Invalid timezone selected.';
      }

      // Validate FQDN (basic validation)
      if (!empty($manager_fqdn_input)) {
        if (!preg_match('/^[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?(\.[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?)*$/', $manager_fqdn_input)) {
          $errors[] = 'Invalid FQDN format.';
        }
      }

      if (empty($errors)) {
        $_SESSION['display_timezone'] = $timezone;
        save_setting( 'system_timezone', $timezone);

        if (!empty($manager_fqdn_input)) {
          save_setting( 'manager_fqdn', $manager_fqdn_input);
          $manager_fqdn = $manager_fqdn_input;
        }

        $notice = 'General settings saved.';
      } else {
        $notice = implode(' ', $errors);
      }
    }
    // ACME actions
    if (!empty($_POST['save_acme'])) {
      $acme_domain = trim($_POST['acme_domain'] ?? '');
      $acme_email = trim($_POST['acme_email'] ?? '');
      if ($acme_domain !== '' && !preg_match('/^(?=.{1,253}$)(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+[A-Za-z]{2,63}$/', $acme_domain)) {
        $notice = 'The ACME domain must be a host name, such as manager.example.com.';
      } else {
      save_setting('acme_domain',$acme_domain);
      save_setting('acme_email',$acme_email);
      $notice = 'ACME settings saved.';
      }
    }

    // SMTP actions
    // SMTP used to be saved here too, from a modal further down this file that
    // nothing ever opened. It persisted host, port, username, password and
    // encryption but not the From address or From name - the fields the alert
    // sender actually reads. Two editors for one set of settings is how
    // settings.php and smtp_settings.php drifted apart until this one leaked
    // the stored password into the page and wiped it on a blank save.
    // smtp_settings.php is the editor now; the SMTP card links to it.

    // Proxy settings actions
    if (!empty($_POST['save_proxy'])) {
      $proxy_port_start = trim($_POST['proxy_port_start'] ?? '8100');
      $proxy_port_end = trim($_POST['proxy_port_end'] ?? '8199');
      
      // Validate port ranges
      if (!is_numeric($proxy_port_start) || !is_numeric($proxy_port_end) || 
          $proxy_port_start < 1024 || $proxy_port_end > 65535 || 
          $proxy_port_start >= $proxy_port_end) {
        $notice = 'Invalid port range. Start must be >= 1024, end <= 65535, and start < end.';
      } else {
        save_setting('proxy_port_start',$proxy_port_start);
        save_setting('proxy_port_end',$proxy_port_end);
        $notice = 'Proxy settings saved.';
      }
    }
    
    // Backup retention settings actions
    if (!empty($_POST['save_backup_retention'])) {
      $days_input     = (int)trim($_POST['backup_retention_days'] ?? '90');
      $min_keep_input = (int)trim($_POST['backup_retention_min_keep'] ?? '3');

      // 0 disables retention entirely; anything else must be a sane window.
      if ($days_input !== 0 && ($days_input < 1 || $days_input > 3650)) {
        $notice = 'Retention must be between 1 and 3650 days, or 0 to keep backups indefinitely.';
      } elseif ($min_keep_input < 1 || $min_keep_input > 100) {
        $notice = 'Minimum backups to keep must be between 1 and 100.';
      } else {
        save_setting('backup_retention_days', $days_input);
        save_setting('backup_retention_min_keep', $min_keep_input);
        $backup_retention_days = $days_input;
        $backup_retention_min_keep = $min_keep_input;
        $msg = $days_input === 0
          ? 'Backup retention disabled: backups are kept indefinitely.'
          : "Backup retention set to $days_input days, always keeping the $min_keep_input newest per firewall.";
        header('Location: /settings.php?notice=' . urlencode($msg));
        exit;
      }
    }
    
    // ACME and fail2ban actions live on acme.php and fail2ban.php. Copies of
    // both handlers sat here with no form posting to them (removed in 3.82.0).
  }
}

// Gather ACME cert info
$cert_info = null;
// Only a host name builds a certificate path (3.128.0): '../' in a saved value reached other directories.
if (!empty($acme_domain) && preg_match('/^(?=.{1,253}$)(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+[A-Za-z]{2,63}$/', $acme_domain)) {
  $candidates = [
    '/etc/letsencrypt/live/'.$acme_domain.'/fullchain.pem',
    '/var/log/opnmgr/config/live/'.$acme_domain.'/fullchain.pem',
    '/var/log/opnmgr/config/live/'.str_replace('www.','',$acme_domain).'/fullchain.pem'
  ];
  foreach ($candidates as $rawpath) {
    if (file_exists($rawpath)) {
      $end = trim(shell_exec('openssl x509 -enddate -noout -in '.escapeshellarg($rawpath).' 2>/dev/null'));
      if (preg_match('/=([\d\w:\- ]+)$/',$end,$m)) { $cert_info = $m[1]; break; }
    }
  }
}

// Fail2Ban status
$fbin = trim(shell_exec('command -v fail2ban-client || true'));
$jails = [];
if (!empty($fbin)) {
  $s = trim(shell_exec($fbin.' status 2>/dev/null'));
  if (preg_match('/Jail list:\s*(.*)$/m',$s,$m)) {
    $list = array_map('trim',explode(',', $m[1]));
    foreach($list as $j) if ($j) $jails[] = $j;
  }
}

include __DIR__ . '/inc/header.php';
?>
<link rel="stylesheet" href="/assets/css/pages/settings.css?v=<?= rawurlencode(APP_VERSION) ?>">
<div class="page-header"><h1>Settings</h1>
  <p class="page-description">Configure the manager: AI analysis, health, notifications, backups, access and security.</p></div>
<?php if ($notice !== ''):
  // 3.103.2: every save sets $notice, but nothing displayed it, so a refused change looked like a successful one.
  $noticeBad = (bool)preg_match('/not saved|bad csrf|must|unknown|permission|invalid|failed|error/i', $notice); ?>
<div class="alert alert-<?= $noticeBad ? 'warning' : 'success' ?> py-2" role="<?= $noticeBad ? 'alert' : 'status' ?>"><?= htmlspecialchars($notice) ?></div>
<?php endif; ?>
<div class="row g-2">
  <?php
  // These were sidebar entries of their own, then briefly a sidebar dropdown.
  // They belong here: a card can say what the page is for, which a menu entry
  // cannot, and "configure the manager" is one destination rather than five.
  ?>

  <!-- AI Analysis -->
  <div class="col-md-3">
    <div class="card h-100">
      <div class="card-body text-center p-2">
        <div class="mb-2">
          <i class="fas fa-wand-magic-sparkles fa-2x text-info"></i>
        </div>
        <h2 class="h6 card-title">AI Analysis</h2>
        <p class="card-text text-muted small">
          <?php
          // Say whether it is on, because it is off by default and the page is
          // otherwise indistinguishable from one that is simply unused.
          echo (function_exists('ai_enabled') && ai_enabled())
              ? 'Provider and model'
              : 'Disabled - opt in';
          ?>
        </p>
        <a href="ai_settings.php" class="btn btn-info btn-sm w-100">
          <i class="fas fa-cog me-1"></i>Configure
        </a>
      </div>
    </div>
  </div>

  <!-- Manager Health -->
  <?php if (!function_exists('can') || can('health.view')): ?>
  <div class="col-md-3">
    <div class="card h-100">
      <div class="card-body text-center p-2">
        <div class="mb-2">
          <i class="fas fa-heartbeat fa-2x text-danger"></i>
        </div>
        <h2 class="h6 card-title">Manager Health</h2>
        <p class="card-text text-muted small">This server, not the fleet</p>
        <a href="health_monitor.php" class="btn btn-danger btn-sm w-100">
          <i class="fas fa-stethoscope me-1"></i>Open
        </a>
      </div>
    </div>
  </div>
  <?php endif; ?>

  <!-- Agent Updates -->
  <?php
  // What the manager knew but showed nowhere. agent_rollout_state() and
  // LATEST_AGENT_VERSION appeared only in agent_checkin.php, scripts/ and tests,
  // so "a new agent is available" was visible on the command line and in no page
  // at all - while the rollout header claimed the manager "still shows it".
  $ar_state = agent_rollout_state();
  $ar_auto  = agent_rollout_auto_promote_enabled();
  $ar_behind = 0;
  try {
      $ar_behind = (int) db()->query(
          "SELECT COUNT(*) FROM firewalls WHERE agent_version IS NOT NULL AND agent_version <> ''
             AND agent_version <> " . db()->quote($ar_state['version'])
      )->fetchColumn();
  } catch (Throwable $e) { $ar_behind = 0; }
  ?>
  <?php
  require_once __DIR__ . '/inc/firewall_location.php';
  $sl_cur = server_location_get();
  $sl_sites = db()->query("SELECT s.id, s.name, s.address, c.name AS customer FROM sites s LEFT JOIN customers c ON c.id = s.customer_id
                            WHERE s.is_active = 1 ORDER BY c.name, s.name")->fetchAll(PDO::FETCH_ASSOC);
  $sl_mode = $sl_cur['mode'] ?? 'auto';
  ?>
  <div class="col-md-6" id="server_location">
    <div class="card h-100">
      <div class="card-body p-3">
        <h2 class="h6 card-title"><i class="fas fa-location-dot me-2 text-info"></i>Management server location</h2>
        <p class="card-text text-muted small mb-2">Where this server appears on the dashboard map.
          <?= $sl_cur ? 'Now: <strong>' . htmlspecialchars($sl_cur['label']) . '</strong> (' . htmlspecialchars(sprintf('%.4f, %.4f', $sl_cur['latitude'], $sl_cur['longitude'])) . ').'
                      : 'Now: automatic, from the server\'s public IP address (often the hosting provider\'s location).' ?></p>
        <form method="post" class="vstack gap-2">
          <input type="hidden" name="csrf" value="<?= htmlspecialchars(csrf_token()) ?>">
          <div class="d-flex flex-wrap gap-3" role="radiogroup" aria-label="Location source">
            <?php foreach (['site' => 'A site', 'address' => 'An address', 'coordinates' => 'Coordinates', 'auto' => 'Automatic (GeoIP)'] as $k => $l): ?>
            <div class="form-check"><input class="form-check-input" type="radio" name="server_location_mode" id="sl-<?= $k ?>" value="<?= $k ?>" <?= $sl_mode === $k ? 'checked' : '' ?>>
              <label class="form-check-label small" for="sl-<?= $k ?>"><?= $l ?></label></div>
            <?php endforeach; ?>
          </div>
          <div><label class="form-label small mb-1" for="sl-site">Site</label>
            <select class="form-select form-select-sm" id="sl-site" name="server_location_site_id">
              <option value="0">-</option>
              <?php foreach ($sl_sites as $st): ?><option value="<?= (int)$st['id'] ?>" <?= ($sl_cur['site_id'] ?? 0) === (int)$st['id'] ? 'selected' : '' ?>><?= htmlspecialchars(($st['customer'] ? $st['customer'] . ' / ' : '') . $st['name'] . ($st['address'] ? '' : ' (no address)')) ?></option><?php endforeach; ?>
            </select></div>
          <div><label class="form-label small mb-1" for="sl-address">Address</label>
            <input class="form-control form-control-sm" id="sl-address" name="server_location_address" placeholder="Street, city, country" value="<?= $sl_mode === 'address' ? htmlspecialchars($sl_cur['label'] ?? '') : '' ?>"></div>
          <div class="row g-2">
            <div class="col"><label class="form-label small mb-1" for="sl-lat">Latitude</label>
              <input class="form-control form-control-sm" id="sl-lat" name="server_location_lat" inputmode="decimal" value="<?= $sl_mode === 'coordinates' ? htmlspecialchars((string)$sl_cur['latitude']) : '' ?>"></div>
            <div class="col"><label class="form-label small mb-1" for="sl-lon">Longitude</label>
              <input class="form-control form-control-sm" id="sl-lon" name="server_location_lon" inputmode="decimal" value="<?= $sl_mode === 'coordinates' ? htmlspecialchars((string)$sl_cur['longitude']) : '' ?>"></div>
          </div>
          <div><button class="btn btn-sm btn-primary" name="save_server_location" value="1">Save location</button></div>
        </form>
        <?php $geo_mode = in_array($rows['geoip_lookup_mode'] ?? '', ['https', 'http'], true) ? $rows['geoip_lookup_mode'] : 'off'; ?>
        <form method="post" class="vstack gap-2 mt-3 pt-3 border-top" id="geoip_lookup">
          <input type="hidden" name="csrf" value="<?= htmlspecialchars(csrf_token()) ?>">
          <h3 class="h6 mb-0">IP geolocation (ip-api.com)</h3>
          <p class="small text-muted mb-0">Places the server (Automatic) and firewalls without a manual, site or customer location by their public address.
            The free service answers over plain HTTP only, so its answers can be changed on the way and the address is visible on the path.</p>
          <div class="d-flex flex-wrap gap-3" role="radiogroup" aria-label="IP geolocation">
            <?php foreach (['off' => 'Off', 'https' => 'HTTPS (ip-api.com Pro key)', 'http' => 'Plain HTTP (free, unauthenticated)'] as $k => $l): ?>
            <div class="form-check"><input class="form-check-input" type="radio" name="geoip_lookup_mode" id="geo-<?= $k ?>" value="<?= $k ?>" <?= $geo_mode === $k ? 'checked' : '' ?>>
              <label class="form-check-label small" for="geo-<?= $k ?>"><?= htmlspecialchars($l) ?></label></div>
            <?php endforeach; ?>
          </div>
          <div><label class="form-label small mb-1" for="geo-key">ip-api.com Pro key<?= ($rows['geoip_ipapi_key'] ?? '') !== '' ? ' (stored; leave empty to keep it)' : '' ?></label>
            <input type="password" class="form-control form-control-sm" id="geo-key" name="geoip_ipapi_key" autocomplete="new-password" spellcheck="false" maxlength="64"></div>
          <div><button class="btn btn-sm btn-primary" name="save_geoip" value="1">Save geolocation</button></div>
        </form>
      </div>
    </div>
  </div>
  <?php require_once __DIR__ . '/inc/policy/policy.php'; $tpMode = policy_two_person_mode(); $tpApprovers = policy_two_person_approvers(); ?>
  <div class="col-md-6" id="change_approval">
    <div class="card h-100">
      <div class="card-body p-3">
        <h2 class="h6 card-title"><i class="fas fa-user-check me-2 text-info"></i>Change approval</h2>
        <p class="card-text text-muted small mb-2">Every change to a firewall (policies, security profiles, VPNs) is planned, then approved, then applied.
          Two-person approval stops the person who planned a change from also approving it. High impact means management restrictions,
          IP reputation or geographic blocking, site-to-site tunnels, the emergency table, block rules, or three or more firewalls at once.
          Emergency blocking is never delayed by it.</p>
        <form method="post" class="vstack gap-2">
          <input type="hidden" name="csrf" value="<?= htmlspecialchars(csrf_token()) ?>">
          <div role="radiogroup" aria-label="Two-person approval" class="vstack gap-1">
            <?php foreach (policy_two_person_modes() as $k => $l): ?>
            <div class="form-check"><input class="form-check-input" type="radio" name="two_person_mode" id="tp-<?= $k ?>" value="<?= $k ?>" <?= $tpMode === $k ? 'checked' : '' ?>>
              <label class="form-check-label small" for="tp-<?= $k ?>"><?= htmlspecialchars($l) ?></label></div>
            <?php endforeach; ?>
          </div>
          <?php if ($tpApprovers < 2): ?><div class="alert alert-warning small py-1 mb-0" role="note">Only <?= (int)$tpApprovers ?> active user may approve changes.
            With two-person approval on, changes that need it cannot be approved until a second administrator exists.</div><?php endif; ?>
          <div><button class="btn btn-sm btn-primary" name="save_two_person" value="1">Save change approval</button></div>
        </form>
      </div>
    </div>
  </div>
  <?php require_once __DIR__ . '/inc/dashboard/map_tiles.php'; $mt = dashboard_map_tiles(); $mts = dashboard_map_tile_settings(); ?>
  <div class="col-md-6" id="map_tiles">
    <div class="card h-100">
      <div class="card-body p-3">
        <h2 class="h6 card-title"><i class="fas fa-map me-2 text-info"></i>Dashboard map tiles</h2>
        <p class="card-text text-muted small mb-2">The background of the dashboard's Locations map. Now:
          <strong><?= htmlspecialchars(['osm' => 'OpenStreetMap', 'custom' => 'custom provider', 'self' => 'self-hosted tiles', 'disabled' => 'turned off (locations list)'][$mt['mode']]) ?></strong>.
          <?php if (!empty($mts['dashboard_map_last_ok'])): ?>Last tiles loaded by a browser: <?= htmlspecialchars($mts['dashboard_map_last_ok']) ?>.<?php endif; ?>
          <?php if (!empty($mts['dashboard_map_last_fail']) && (empty($mts['dashboard_map_last_ok']) || $mts['dashboard_map_last_fail'] > $mts['dashboard_map_last_ok'])): ?><span class="text-warning">Last failure (since the last success): <?= htmlspecialchars($mts['dashboard_map_last_fail']) ?>
            (<?= htmlspecialchars(['blocked' => 'access blocked by the provider', 'csp' => 'blocked by the browser\'s security policy', 'error' => 'tiles did not load'][$mts['dashboard_map_last_fail_reason'] ?? ''] ?? 'unknown') ?>).</span><?php endif; ?></p>
        <form method="post" class="vstack gap-2" id="map-tiles-form">
          <input type="hidden" name="csrf" value="<?= htmlspecialchars(csrf_token()) ?>">
          <div role="radiogroup" aria-label="Map provider" class="vstack gap-1">
            <?php foreach (['osm' => 'OpenStreetMap (default, free, no key)', 'custom' => 'Another provider (https XYZ tiles)', 'self' => 'Self-hosted tiles on this server', 'disabled' => 'No background map: list firewall locations'] as $k => $l): ?>
            <div class="form-check"><input class="form-check-input" type="radio" name="map_tile_mode" id="mt-<?= $k ?>" value="<?= $k ?>" <?= $mt['mode'] === $k ? 'checked' : '' ?>>
              <label class="form-check-label small" for="mt-<?= $k ?>"><?= $l ?></label></div>
            <?php endforeach; ?>
          </div>
          <div><label class="form-label small mb-1" for="mt-url">Tile URL (other provider or self-hosted)</label>
            <input class="form-control form-control-sm font-monospace" id="mt-url" name="map_tile_url" maxlength="300" placeholder="https://tiles.example.net/{z}/{x}/{y}.png  or  /tiles/{z}/{x}/{y}.png" value="<?= $mt['custom'] ? htmlspecialchars($mt['url']) : '' ?>">
            <div class="form-text">https with {z}, {x} and {y} (optionally a {s}. subdomain), no query string; or a path on this server. If a provider needs an API key in the URL, it is visible to every viewer's browser.</div></div>
          <div><label class="form-label small mb-1" for="mt-attr">Attribution (plain text, required by the provider)</label>
            <input class="form-control form-control-sm" id="mt-attr" name="map_tile_attribution" maxlength="200" placeholder="© OpenStreetMap contributors" value="<?= $mt['custom'] ? htmlspecialchars($mt['attribution']) : '' ?>"></div>
          <div class="d-flex flex-wrap gap-2">
            <button class="btn btn-sm btn-primary" name="save_map_tiles" value="1">Save map tiles</button>
            <button class="btn btn-sm btn-secondary" type="button" id="mt-test" <?= $mt['mode'] === 'disabled' ? 'disabled' : '' ?>>Test provider</button>
            <button class="btn btn-sm btn-outline-secondary" name="reset_map_tiles" value="1" formnovalidate>Reset to default</button>
          </div>
          <div id="mt-test-result" class="small" role="status" aria-live="polite"></div>
        </form>
        <details class="small mt-2"><summary>Privacy, OpenStreetMap's rules and troubleshooting</summary>
          <ul class="mt-2 mb-0 ps-3 text-muted">
            <li>Each viewer's browser loads tiles directly; OPNManager never fetches or proxies them. The provider sees the viewer's IP address and the
              map area; OpenStreetMap also sees this installation's address (its origin, without any path or query), which its policy requires.
              Firewall names, customers and addresses are never sent.</li>
            <li>OpenStreetMap's public tiles are a donated service with a <a href="https://operations.osmfoundation.org/policies/tiles/" target="_blank" rel="noopener">usage policy</a>:
              the map loads only what is on screen, caches normally and shows the required attribution. For heavy use (many wall screens) use another
              provider or host your own tiles.</li>
            <li><em>Test provider</em> loads one tile in your browser for the saved provider; save first after changing it.</li>
            <li>"Map temporarily unavailable" on the dashboard: <em>access blocked</em> means the provider refused the requests (for OpenStreetMap,
              check that no proxy or browser extension strips the Referer header); <em>security policy</em> means the URL's host is not the saved one
              (reload the page after saving); <em>tiles did not load</em> means a network problem or an outage. Retry is manual; the locations list works without tiles.</li>
          </ul>
        </details>
      </div>
    </div>
  </div>
  <script nonce="<?= csp_nonce() ?>">
  (function () {
    var btn = document.getElementById('mt-test'), out = document.getElementById('mt-test-result');
    if (!btn) { return; }
    var tile = <?= json_encode(['mode' => $mt['mode'], 'url' => $mt['url'], 'referrer' => $mt['referrer_policy']], JSON_HEX_TAG | JSON_HEX_AMP | JSON_UNESCAPED_SLASHES) ?>;
    btn.addEventListener('click', function () {
      var src = tile.url.replace('{s}', 'a').replace('{z}', '0').replace('{x}', '0').replace('{y}', '0');
      var img = new Image();
      img.referrerPolicy = tile.referrer;
      out.className = 'small text-muted';
      out.textContent = 'Loading one tile…';
      var done = function (ok, text) { out.className = 'small ' + (ok ? 'text-success' : 'text-danger'); out.textContent = text; };
      img.onload = function () {
        if (tile.mode !== 'osm' || !window.fetch) { done(true, 'A tile loaded (' + img.naturalWidth + '×' + img.naturalHeight + ').'); return; }
        // OpenStreetMap sends an "access blocked" image as HTTP 200 marked uncacheable; real tiles carry max-age.
        fetch(src, { mode: 'cors', credentials: 'omit', cache: 'force-cache', referrerPolicy: 'strict-origin-when-cross-origin' }).then(function (r) {
          var cc = (r.headers.get('cache-control') || '').toLowerCase();
          if (/no-cache|no-store/.test(cc) && !/max-age=[1-9]/.test(cc)) { done(false, 'OpenStreetMap answered with an "access blocked" image. See troubleshooting below.'); }
          else { done(true, 'OpenStreetMap served a map tile normally.'); }
        }).catch(function () { done(true, 'A tile loaded; the block check could not run in this browser.'); });
      };
      img.onerror = function () { done(false, 'The tile did not load: the provider is unreachable, refused the request, or the URL is wrong.'); };
      img.src = src;
    });
  })();
  </script>
  <?php if (!function_exists('can') || can('system.maintenance')): ?>
  <div class="col-md-6">
    <div class="card h-100">
      <div class="card-body p-3">
        <h2 class="h6 card-title">
          <i class="fas fa-download me-2 text-info"></i>Agent Updates
          <?php if ($ar_behind > 0): ?>
            <span class="badge bg-warning text-dark ms-1"><?= $ar_behind ?> behind</span>
          <?php endif ?>
        </h2>
        <p class="card-text text-muted small mb-2">
          Published <strong>v<?= htmlspecialchars($ar_state['version']) ?></strong>,
          stage <strong><?= htmlspecialchars($ar_state['stage']) ?></strong><?php
            if ($ar_state['superseded'] && !$ar_auto): ?> &mdash; held, because the stored stage was
            promoted for v<?= htmlspecialchars($ar_state['promoted_version'] ?: 'nothing') ?><?php
            endif ?>.
          <?php if ($ar_behind > 0 && $ar_state['stage'] === 'held' && !$ar_auto): ?>
            <br><span class="text-warning">
              <i class="fas fa-exclamation-triangle me-1"></i>
              <?= $ar_behind ?> firewall<?= $ar_behind === 1 ? '' : 's' ?> could take this update but
              <?= $ar_behind === 1 ? 'is' : 'are' ?> not being offered it.
            </span>
          <?php endif ?>
        </p>
        <form method="POST" class="mb-0">
          <input type="hidden" name="csrf" value="<?= htmlspecialchars(csrf_token()) ?>">
          <input type="hidden" name="save_agent_updates" value="1">
          <div class="form-check form-switch mb-2">
            <input class="form-check-input" type="checkbox" role="switch"
                   id="agent_auto_promote" name="agent_auto_promote" value="1"
                   <?= $ar_auto ? 'checked' : '' ?>>
            <label class="form-check-label small" for="agent_auto_promote">
              Update agents automatically
            </label>
          </div>
          <p class="text-muted small mb-2">
            <?php if ($ar_auto): ?>
              On. A newly published version goes to the whole fleet, and each firewall
              installs it on its next check-in - about two minutes - without being asked.
            <?php else: ?>
              Off. A new version is held until promoted by name, so publishing a release
              and changing every firewall stay separate acts.
            <?php endif ?>
          </p>
          <button type="submit" class="btn btn-info btn-sm">
            <i class="fas fa-save me-1"></i>Save
          </button>
          <a href="/firewalls.php" class="btn btn-outline-secondary btn-sm">View fleet</a>
        </form>
      </div>
    </div>
  </div>
  <?php endif; ?>

  <!-- Security policy (3.80.1) -->
  <?php if (function_exists('can') && can('security.manage')):
    // A missing row is the secure default: raw shell off, MFA required.
    $sp_raw   = in_array($rows['raw_command_mode'] ?? '', ['off', 'approved', 'any'], true)
        ? $rows['raw_command_mode']
        : ((($rows['raw_command_enabled'] ?? '0') === '1') ? 'any' : 'off');
    $sp_mfa   = ($rows['require_mfa_for_admins'] ?? '1') === '1';
    $sp_claim = (int)($rows['agent_claim_window_hours'] ?? 24);
  ?>
  <div class="col-md-6">
    <div class="card h-100">
      <div class="card-body p-3">
        <h2 class="h6 card-title"><i class="fas fa-shield-alt me-2 text-danger"></i>Security Policy</h2>
        <form method="POST" class="mb-0">
          <input type="hidden" name="csrf" value="<?= htmlspecialchars(csrf_token()) ?>">
          <input type="hidden" name="save_security_policy" value="1">
          <div class="form-check form-switch mb-1">
            <input class="form-check-input" type="checkbox" role="switch" id="require_mfa_for_admins"
                   name="require_mfa_for_admins" value="1" <?= $sp_mfa ? 'checked' : '' ?>>
            <label class="form-check-label small" for="require_mfa_for_admins">Require two-factor authentication for administrators</label>
          </div>
          <p class="text-muted small mb-2">Administrators without a second factor are sent to enrol at their next request, not locked out.</p>
          <label class="form-label small mb-1" for="raw_command_mode">Raw shell commands (administrators only)</label>
          <select class="form-select form-select-sm mb-1 input-w-22" id="raw_command_mode" name="raw_command_mode">
            <option value="off" <?= $sp_raw === 'off' ? 'selected' : '' ?>>Off</option>
            <option value="approved" <?= $sp_raw === 'approved' ? 'selected' : '' ?>>Approved commands only</option>
            <option value="any" <?= $sp_raw === 'any' ? 'selected' : '' ?>>Any command (unrestricted root shell)</option>
          </select>
          <p class="text-muted small mb-2">Raw commands run as root on firewalls. <em>Approved commands only</em> accepts just the
            patterns in the <a href="/approved_commands.php">approved command catalogue</a>. Structured operations work in every mode.</p>
          <label class="form-label small mb-1" for="agent_claim_window_hours">Enrolment claim window (hours)</label>
          <input type="number" class="form-control form-control-sm mb-1 input-w-8" min="0" max="720"
                 id="agent_claim_window_hours" name="agent_claim_window_hours" value="<?= $sp_claim ?>">
          <p class="text-muted small mb-2">An agent may bind itself to an unclaimed firewall only this long after an enrolment token was redeemed for it. 0 restores trust-on-first-use.</p>
          <button type="submit" class="btn btn-danger btn-sm"><i class="fas fa-save me-1"></i>Save</button>
        </form>
      </div>
    </div>
  </div>
  <?php endif; ?>

  <!-- System Update -->
  <?php if (!function_exists('can') || can('system.maintenance')): ?>
  <div class="col-md-3">
    <div class="card h-100">
      <div class="card-body text-center p-2">
        <div class="mb-2">
          <i class="fas fa-sync-alt fa-2x text-primary"></i>
        </div>
        <h2 class="h6 card-title">System Update</h2>
        <p class="card-text text-muted small">Update OPNManager itself</p>
        <a href="system_update.php" class="btn btn-primary btn-sm w-100">
          <i class="fas fa-download me-1"></i>Check
        </a>
      </div>
    </div>
  </div>
  <?php endif; ?>

  <!-- ACME / Certificates -->
  <div class="col-md-3">
    <div class="card h-100">
      <div class="card-body text-center p-2">
        <div class="mb-2">
          <i class="fas fa-certificate fa-2x text-success"></i>
        </div>
        <h2 class="h6 card-title">ACME / Certificates</h2>
        <p class="card-text text-muted small">SSL certificates</p>
        <a href="acme.php" class="btn btn-success btn-sm w-100">
          <i class="fas fa-cog me-1"></i>Configure
        </a>
      </div>
    </div>
  </div>

  <!-- Agent authentication (3.85.0) -->
  <div class="col-md-3">
    <div class="card h-100">
      <div class="card-body text-center p-2">
        <div class="mb-2">
          <i class="fas fa-key fa-2x text-warning"></i>
        </div>
        <h2 class="h6 card-title">Agent authentication</h2>
        <p class="card-text text-muted small">Signing mode, inventory, exemptions, rotation</p>
        <a href="agent_authentication.php" class="btn btn-warning btn-sm w-100">
          <i class="fas fa-cog me-1"></i>Configure
        </a>
      </div>
    </div>
  </div>

  <!-- Alert Settings -->
  <div class="col-md-3">
    <div class="card h-100">
      <div class="card-body text-center p-2">
        <div class="mb-2">
          <i class="fas fa-bell fa-2x text-warning"></i>
        </div>
        <h2 class="h6 card-title">Alert Settings</h2>
        <p class="card-text text-muted small">Email alerts</p>
        <a href="alerts.php" class="btn btn-warning btn-sm w-100">
          <i class="fas fa-cog me-1"></i>Configure
        </a>
      </div>
    </div>
  </div>

  <!-- Backup Retention -->
  <div class="col-md-3">
    <div class="card h-100">
      <div class="card-body text-center p-2">
        <div class="mb-2">
          <i class="fas fa-database fa-2x text-primary"></i>
        </div>
        <h2 class="h6 card-title">Backup Retention</h2>
        <p class="card-text text-muted small">Backup settings</p>
        <button class="btn btn-primary btn-sm w-100" data-bs-toggle="modal" data-bs-target="#backupRetentionModal">
          <i class="fas fa-cog me-1"></i>Configure
        </button>
      </div>
    </div>
  </div>

  <!-- Branding -->
  <div class="col-md-3">
    <div class="card h-100">
      <div class="card-body text-center p-2">
        <div class="mb-2">
          <i class="fas fa-palette fa-2x text-info"></i>
        </div>
        <h2 class="h6 card-title">Branding</h2>
        <p class="card-text text-muted small">Colors & logo</p>
        <a href="branding.php" class="btn btn-info btn-sm w-100">
          <i class="fas fa-cog me-1"></i>Configure
        </a>
      </div>
    </div>
  </div>

  <!-- Single sign-on (security.sso) -->
  <div class="col-md-3">
    <div class="card h-100">
      <div class="card-body text-center p-2">
        <div class="mb-2">
          <i class="fas fa-right-to-bracket fa-2x text-primary" aria-hidden="true"></i>
        </div>
        <h2 class="h6 card-title">Single sign-on</h2>
        <p class="card-text text-muted small">OpenID Connect provider</p>
        <a href="sso_settings.php" class="btn btn-primary btn-sm w-100">
          <i class="fas fa-cog me-1" aria-hidden="true"></i>Configure
        </a>
      </div>
    </div>
  </div>

  <!-- Fail2Ban -->
  <div class="col-md-3">
    <div class="card h-100">
      <div class="card-body text-center p-2">
        <div class="mb-2">
          <i class="fas fa-shield-alt fa-2x text-danger"></i>
        </div>
        <h2 class="h6 card-title">Fail2Ban</h2>
        <p class="card-text text-muted small">IP blocking</p>
        <a href="fail2ban.php" class="btn btn-danger btn-sm w-100">
          <i class="fas fa-cog me-1"></i>Configure
        </a>
      </div>
    </div>
  </div>

  <!-- GeoIP Blocking -->
  <div class="col-md-3">
    <div class="card h-100">
      <div class="card-body text-center p-2">
        <div class="mb-2">
          <i class="fas fa-globe fa-2x text-danger"></i>
        </div>
        <h2 class="h6 card-title">Geographic restrictions</h2>
        <p class="card-text text-muted small">Country-based blocking (Security Center)</p>
        <a href="security_geo.php" class="btn btn-danger btn-sm w-100">
          <i class="fas fa-ban me-1"></i>Configure
        </a>
      </div>
    </div>
  </div>

  <!-- General Settings -->
  <div class="col-md-3">
    <div class="card h-100">
      <div class="card-body text-center p-2">
        <div class="mb-2">
          <i class="fas fa-cog fa-2x text-secondary"></i>
        </div>
        <h2 class="h6 card-title">General Settings</h2>
        <p class="card-text text-muted small">Timezone & preferences</p>
        <a href="#generalSettings" data-bs-toggle="modal" class="btn btn-secondary btn-sm w-100">
          <i class="fas fa-cog me-1"></i>Configure
        </a>
      </div>
    </div>
  </div>

  <!-- SMTP Settings -->
  <div class="col-md-3">
    <div class="card h-100">
      <div class="card-body text-center p-2">
        <div class="mb-2">
          <i class="fas fa-envelope fa-2x text-info"></i>
        </div>
        <h2 class="h6 card-title">SMTP Settings</h2>
        <?php
        // The card said only "Email server", so the page gave no hint which
        // server. This installation spent a long time pointed at a mail
        // provider nobody had chosen, failing every delivery, with the Settings
        // page showing nothing either way. Show the host and whether delivery
        // is working, so the question is answerable from here.
        $smtp_configured = trim((string) $smtp_host) !== '';
        $delivery_ok = true;
        try {
            require_once __DIR__ . '/inc/notification_health.php';
            $delivery_ok = notification_health_problems() === [];
        } catch (Throwable $e) {
            // Status is a nicety; never let it break the settings page.
        }
        ?>
        <p class="card-text small mb-2">
          <?php if ($smtp_configured): ?>
            <code><?php echo htmlspecialchars($smtp_host); ?></code>
            <span class="d-block text-muted"><?php echo htmlspecialchars($smtp_username ?: 'no username'); ?></span>
            <span class="badge bg-<?php echo $delivery_ok ? 'success' : 'danger'; ?> mt-1">
              <?php echo $delivery_ok ? 'Delivering' : 'Delivery failing'; ?>
            </span>
          <?php else: ?>
            <span class="text-muted">Not configured</span>
          <?php endif; ?>
        </p>
        <a href="smtp_settings.php" class="btn btn-info btn-sm w-100">
          <i class="fas fa-cog me-1"></i>Configure
        </a>
      </div>
    </div>
  </div>

  <!-- System Backup & Restore -->
  <div class="col-md-3">
    <div class="card h-100">
      <div class="card-body text-center p-2">
        <div class="mb-2">
          <i class="fas fa-archive fa-2x text-success"></i>
        </div>
        <h2 class="h6 card-title">System Backup</h2>
        <p class="card-text text-muted small">Backup & restore</p>
        <a href="system_backup.php" class="btn btn-success btn-sm w-100">
          <i class="fas fa-cog me-1"></i>Configure
        </a>
      </div>
    </div>
  </div>

  <!-- Tunnel Management -->
  <div class="col-md-3">
    <div class="card h-100">
      <div class="card-body text-center p-2">
        <div class="mb-2">
          <i class="fas fa-network-wired fa-2x text-info"></i>
        </div>
        <h2 class="h6 card-title">Tunnel Management</h2>
        <p class="card-text text-muted small">SSH tunnels</p>
        <button class="btn btn-info btn-sm w-100" data-bs-toggle="modal" data-bs-target="#tunnelManagementModal" data-tunnel-action="refresh">
          <i class="fas fa-network-wired me-1"></i>Manage
        </button>
      </div>
    </div>
  </div>

  <!-- Security Scanner (Snyk) -->
  <div class="col-md-3">
    <div class="card h-100">
      <div class="card-body text-center p-2">
        <div class="mb-2">
          <i class="fas fa-shield-alt fa-2x text-danger"></i>
        </div>
        <h2 class="h6 card-title">Security Scanner</h2>
        <p class="card-text text-muted small">Snyk vulnerability scanning</p>
        <a href="security_scan.php" class="btn btn-danger btn-sm w-100">
          <i class="fas fa-shield-alt me-1"></i>Open Dashboard
        </a>
      </div>
    </div>
  </div>

</div>
</div>


<!-- General Settings Modal -->
<div class="modal fade" id="generalSettings" tabindex="-1" aria-labelledby="generalSettings-title">
  <div class="modal-dialog modal-lg">
    <div class="modal-content border-secondary">
      <div class="modal-header border-secondary">
        <h2 id="generalSettings-title" class="h5 modal-title">
          <i class="fas fa-cog me-2 text-info"></i>General Settings
        </h2>
        <button type="button" class="btn-close" data-bs-dismiss="modal" aria-label="Close"></button>
      </div>
      <form method="post">
        <div class="modal-body">
          <input type="hidden" name="csrf" value="<?php echo csrf_token(); ?>">
          <div class="mb-4">
            <label for="timezone" class="form-label fw-bold">
              <i class="fas fa-globe me-2 text-info"></i>Display Timezone
            </label>
            <select id="timezone" name="timezone" class="form-select border-secondary">
              <?php
              $current_tz = $_SESSION['display_timezone'] ?? 'America/New_York';
              foreach (timezone_identifiers_list() as $tz) {
                $selected = ($tz === $current_tz) ? 'selected' : '';
                echo "<option value=\"$tz\" $selected>$tz</option>";
              }
              ?>
            </select>
            <small class="form-text text-muted d-block mt-2">Select your timezone for displaying times throughout the system</small>
          </div>
          <div class="mb-4">
            <label for="manager_fqdn" class="form-label fw-bold">
              <i class="fas fa-server me-2 text-info"></i>Manager FQDN
            </label>
            <input type="text" id="manager_fqdn" name="manager_fqdn" class="form-control border-secondary"
                   value="<?php echo htmlspecialchars($manager_fqdn); ?>"
                   placeholder="opnmanager.example.com">
            <small class="form-text text-muted d-block mt-2">
              Fully Qualified Domain Name for this manager. Used in agent install commands:
            </small>
            <?php
            $agent_install = agent_install_command();
            // pfSense: the key is per firewall, so Add Firewall shows the complete command. The placeholder
            // is single-quoted text the installer rejects as a key, never shell syntax.
            $pfsense_install = pfsense_install_command(['enroll_key_placeholder' => true]);
            $install_tabs = [
                'Opn'  => ['OPNsense', $agent_install],
                'PfCe' => ['pfSense CE', $pfsense_install],
                'PfPlus' => ['pfSense Plus', $pfsense_install],
            ];
            ?>
            <ul class="nav nav-tabs small mt-2 mb-2" role="tablist" aria-label="Firewall platform">
              <?php $first = true; foreach ($install_tabs as $tid => [$tname]): ?>
              <li class="nav-item" role="presentation"><button type="button" class="nav-link<?php echo $first ? ' active' : ''; ?>" id="setInst<?php echo $tid; ?>Tab" data-bs-toggle="tab" data-bs-target="#setInst<?php echo $tid; ?>" role="tab" aria-controls="setInst<?php echo $tid; ?>" aria-selected="<?php echo $first ? 'true' : 'false'; ?>"><?php echo htmlspecialchars($tname); ?></button></li>
              <?php $first = false; endforeach; ?>
            </ul>
            <div class="tab-content small">
              <?php $first = true; foreach ($install_tabs as $tid => [$tname, $inst]): ?>
              <div class="tab-pane fade<?php echo $first ? ' show active' : ''; ?>" id="setInst<?php echo $tid; ?>" role="tabpanel" aria-labelledby="setInst<?php echo $tid; ?>Tab">
                <?php if ($inst['ok']): ?>
                <div class="d-flex align-items-start gap-2">
                  <code class="d-block px-2 py-1 border rounded flex-grow-1" id="setInst<?php echo $tid; ?>Cmd"><?php echo htmlspecialchars($inst['command']); ?></code>
                  <button class="btn btn-sm btn-outline-secondary flex-shrink-0" type="button" data-settings-copy="setInst<?php echo $tid; ?>Cmd"><i class="fas fa-copy me-1" aria-hidden="true"></i>Copy</button>
                </div>
                <?php if ($tid === 'Opn'): ?>
                <div class="form-text">Installs the plugin. Add Firewall shows this command with the firewall's enrollment key added, which also enrolls it; without one, paste the key into Services &rarr; OPNManager Agent. <a href="/add_firewall_page.php#install">Install guide</a>.</div>
                <?php else: ?>
                <div class="form-text">pfSense agent <?php echo htmlspecialchars($inst['readiness']['version']); ?>, verified (<?php echo htmlspecialchars($inst['readiness']['source']); ?>).
                  Replace the placeholder with the firewall's enrollment key; Add Firewall shows the command with it filled in. CE and Plus use the same agent.</div>
                <?php endif; ?>
                <?php else: ?>
                <?php echo agent_install_unavailable_html($inst); ?>
                <?php endif; ?>
              </div>
              <?php $first = false; endforeach; ?>
            </div>
            <script nonce="<?= csp_nonce() ?>">
            function copySettingsInstallCmd(btn, id) {
              navigator.clipboard.writeText(document.getElementById(id).textContent).catch(() => {});
              const html = btn.innerHTML;
              btn.innerHTML = '<i class="fas fa-check me-1" aria-hidden="true"></i>Copied!';
              setTimeout(() => { btn.innerHTML = html; }, 2000);
            }
            document.querySelectorAll('[data-settings-copy]').forEach(function (b) {
              b.addEventListener('click', function () { copySettingsInstallCmd(b, b.dataset.settingsCopy); });
            });
            </script>
          </div>
        </div>
        <div class="modal-footer border-secondary">
          <button type="button" class="btn btn-outline-light" data-bs-dismiss="modal">
            <i class="fas fa-times me-2"></i>Cancel
          </button>
          <button type="submit" name="save_general" class="btn btn-info">
            <i class="fas fa-save me-2"></i>Save Settings
          </button>
        </div>
      </form>
    </div>
  </div>
</div>

<!-- The SMTP modal that stood here was never opened: nothing in this file or
     anywhere else referenced #smtpModal. Its handler also saved host, port,
     username, password and encryption but not the From address or From name,
     which are the fields the alert sender reads. smtp_settings.php is the one
     editor now, linked from the SMTP card above. -->

<!-- Backup Retention Configuration Modal -->
<div class="modal fade" id="backupRetentionModal" tabindex="-1" aria-labelledby="backupRetentionModalLabel" aria-hidden="true">
  <div class="modal-dialog modal-dialog-centered">
    <div class="modal-content">
      <div class="modal-header border-secondary">
        <h2 class="h5 modal-title" id="backupRetentionModalLabel">Backup Retention Configuration</h2>
        <button type="button" class="btn-close" data-bs-dismiss="modal" aria-label="Close"></button>
      </div>
      <form method="post">
        <div class="modal-body">
          <input type="hidden" name="csrf" value="<?php echo csrf_token(); ?>">
          <div class="alert alert-info bg-opacity-25">
            <i class="fas fa-info-circle me-2"></i>
            Backups older than the retention window are deleted by the nightly
            cleanup. The newest backups for each firewall are always kept,
            whatever their age.
          </div>

          <div class="mb-3">
            <label for="backup_retention_days" class="form-label">Retention Period (Days)</label>
            <input type="number" class="form-control border-secondary" id="backup_retention_days" name="backup_retention_days"
                   value="<?php echo htmlspecialchars($backup_retention_days); ?>"
                   min="0" max="3650" step="1">
            <div class="form-text text-light-emphasis">Delete backups older than this many days (1-3650). Set to 0 to keep backups indefinitely.</div>
          </div>

          <div class="mb-3">
            <label for="backup_retention_min_keep" class="form-label">Always Keep Newest</label>
            <input type="number" class="form-control border-secondary" id="backup_retention_min_keep" name="backup_retention_min_keep"
                   value="<?php echo htmlspecialchars($backup_retention_min_keep); ?>"
                   min="1" max="100" step="1">
            <div class="form-text text-light-emphasis">Never delete this many most-recent backups per firewall, even if they are older than the window (1-100). This is what stops a firewall that has stopped checking in from losing every copy of its configuration.</div>
          </div>

          <div class="alert alert-warning bg-opacity-25">
            <i class="fas fa-exclamation-triangle me-2"></i>
            <strong>Note:</strong> Old backups will be permanently deleted during nightly cleanup. This helps manage disk space.
          </div>
        </div>
        <div class="modal-footer border-secondary">
          <button type="button" class="btn btn-secondary" data-bs-dismiss="modal">Cancel</button>
          <button type="submit" name="save_backup_retention" class="btn btn-success">Save Retention Settings</button>
        </div>
      </form>
    </div>
  </div>
</div>

<script nonce="<?= csp_nonce() ?>">
const csrfToken = '<?php echo csrf_token(); ?>';

// Debug: Test Bootstrap modal functionality
</script>


<!-- Tunnel Management Modal -->
<div class="modal fade" id="tunnelManagementModal" tabindex="-1" aria-labelledby="tunnelManagementModalLabel" aria-hidden="true">
  <div class="modal-dialog modal-xl">
    <div class="modal-content">
      <div class="modal-header border-secondary">
        <h2 class="h5 modal-title" id="tunnelManagementModalLabel">
          <i class="fas fa-network-wired me-2"></i>Tunnel Management
        </h2>
        <button type="button" class="btn-close" data-bs-dismiss="modal" aria-label="Close"></button>
      </div>
      <div class="modal-body">
        <div class="alert alert-info bg-opacity-25 mb-3">
          <i class="fas fa-info-circle me-2"></i>
          <strong>Tunnel System Status:</strong> This interface shows all SSH tunnels (active and zombie) and their nginx HTTPS proxy configurations.
          Use the Master Reset to clean up everything if tunnels get stuck.
        </div>
        
        <!-- Summary Cards -->
        <div class="row g-3 mb-4">
          <div class="col-md-3">
            <div class="card">
              <div class="card-body text-center">
                <div id="summary-total" class="h3 mb-0">-</div>
                <small class="text-muted">Total Sessions</small>
              </div>
            </div>
          </div>
          <div class="col-md-3">
            <div class="card bg-success">
              <div class="card-body text-center">
                <div id="summary-active" class="h3 mb-0">-</div>
                <small>Active Tunnels</small>
              </div>
            </div>
          </div>
          <div class="col-md-3">
            <div class="card bg-danger">
              <div class="card-body text-center">
                <div id="summary-zombies" class="h3 mb-0">-</div>
                <small>Zombie Tunnels</small>
              </div>
            </div>
          </div>
          <div class="col-md-3">
            <div class="card bg-warning">
              <div class="card-body text-center">
                <div id="summary-incomplete" class="h3 mb-0">-</div>
                <small>Incomplete</small>
              </div>
            </div>
          </div>
        </div>
        
        <!-- Action Buttons -->
        <div class="d-flex gap-2 mb-3">
          <button type="button" class="btn btn-danger" data-tunnel-action="reset-all">
            <i class="fas fa-power-off me-2"></i>Master Reset (Kill All)
          </button>
          <button type="button" class="btn btn-warning" data-tunnel-action="cleanup-zombies">
            <i class="fas fa-broom me-2"></i>Cleanup Zombies Only
          </button>
          <button type="button" class="btn btn-primary" data-tunnel-action="refresh">
            <i class="fas fa-sync me-2"></i>Refresh
          </button>
        </div>
        
        <!-- Tunnels Table -->
        <div class="table-responsive">
          <table class="table table-striped table-hover">
            <thead>
              <tr>
                <th scope="col">Session</th>
                <th scope="col">Firewall</th>
                <th scope="col">Ports</th>
                <th scope="col">Status</th>
                <th scope="col">Age</th>
                <th scope="col">SSH</th>
                <th scope="col">Nginx</th>
                <th scope="col">Actions</th>
              </tr>
            </thead>
            <tbody id="tunnels-table-body">
              <tr>
                <td colspan="8" class="text-center">
                  <i class="fas fa-spinner fa-spin me-2"></i>Loading...
                </td>
              </tr>
            </tbody>
          </table>
        </div>
      </div>
      <div class="modal-footer border-secondary">
        <button type="button" class="btn btn-secondary" data-bs-dismiss="modal">Close</button>
      </div>
    </div>
  </div>
</div>

</div>

<script nonce="<?= csp_nonce() ?>">
let tunnelRefreshInterval;

// Shows a load failure in the tunnel table (there was no showError on this page, so a failed refresh threw).
function showTunnelLoadError(message) {
    const tbody = document.getElementById('tunnels-table-body');
    if (!tbody) return;
    const row = document.createElement('tr');
    const cell = document.createElement('td');
    cell.colSpan = 8;
    cell.className = 'text-center text-danger';
    cell.textContent = message;
    row.appendChild(cell);
    tbody.replaceChildren(row);
}

function loadTunnelData() {
    fetch('/api/tunnel_reset.php?action=status')
        .then(response => response.json())
        .then(data => {
            if (data.success) {
                updateTunnelDisplay(data.data);
            } else {
                console.error('Error loading tunnel data:', data.error);
                showTunnelLoadError('Failed to load tunnel data');
            }
        })
        .catch(error => {
            console.error('Error:', error);
            showTunnelLoadError('Network error loading tunnel data');
        });
}

function updateTunnelDisplay(data) {
    // Update summary cards
    const total = data.ssh_tunnels.length + data.db_sessions.filter(s => {
        return !data.ssh_tunnels.find(t => t.session_id === s.id);
    }).length;
    
    document.getElementById('summary-total').textContent = total;
    document.getElementById('summary-active').textContent = data.db_sessions.length;
    document.getElementById('summary-zombies').textContent = data.zombie_count;
    document.getElementById('summary-incomplete').textContent = 
        data.ssh_tunnels.filter(t => !t.is_zombie && !data.nginx_listening.includes(String(parseInt(t.port) - 1))).length;
    
    // Build combined tunnel list
    const tbody = document.getElementById('tunnels-table-body');
    
    if (data.ssh_tunnels.length === 0 && data.db_sessions.length === 0) {
        tbody.innerHTML = '<tr><td colspan="8" class="text-center"><i class="fas fa-check-circle text-success me-2"></i>No active tunnels - system clean</td></tr>';
        return;
    }
    
    // Create map of session IDs to data
    const sessionMap = new Map();
    
    // Add SSH tunnels
    data.ssh_tunnels.forEach(tunnel => {
        const sessionId = tunnel.session_id || 'unknown';
        const httpsPort = parseInt(tunnel.port) - 1;
        const hasNginx = data.nginx_listening.includes(String(httpsPort));
        
        if (!sessionMap.has(sessionId)) {
            sessionMap.set(sessionId, {
                session_id: sessionId,
                firewall_id: tunnel.firewall_id,
                tunnel_port: tunnel.port,
                https_port: httpsPort,
                status: tunnel.status,
                created_at: tunnel.created_at,
                is_zombie: tunnel.is_zombie,
                has_ssh: true,
                has_nginx: hasNginx,
                ssh_pid: tunnel.pid
            });
        }
    });
    
    // Add DB sessions without SSH tunnels
    data.db_sessions.forEach(session => {
        if (!sessionMap.has(session.id)) {
            const httpsPort = parseInt(session.tunnel_port) - 1;
            const hasNginx = data.nginx_listening.includes(String(httpsPort));
            
            sessionMap.set(session.id, {
                session_id: session.id,
                firewall_id: session.firewall_id,
                tunnel_port: session.tunnel_port,
                https_port: httpsPort,
                status: session.status,
                created_at: session.created_at,
                is_zombie: false,
                has_ssh: false,
                has_nginx: hasNginx,
                ssh_pid: null
            });
        }
    });
    
    // Convert to array and sort
    const tunnels = Array.from(sessionMap.values()).sort((a, b) => b.session_id - a.session_id);
    
    tbody.innerHTML = tunnels.map(tunnel => {
        // Calculate age
        const age = tunnel.created_at ? 
            Math.round((new Date() - new Date(tunnel.created_at)) / 60000) : '?';
        
        // Status badge
        let statusBadge;
        if (tunnel.is_zombie) {
            statusBadge = '<span class="badge bg-danger"><i class="fas fa-skull me-1"></i>ZOMBIE</span>';
        } else if (tunnel.status === 'active') {
            if (!tunnel.has_ssh || !tunnel.has_nginx) {
                statusBadge = '<span class="badge bg-warning"><i class="fas fa-exclamation-triangle me-1"></i>INCOMPLETE</span>';
            } else {
                statusBadge = '<span class="badge bg-success"><i class="fas fa-check me-1"></i>ACTIVE</span>';
            }
        } else {
            statusBadge = '<span class="badge bg-secondary">CLOSED</span>';
        }
        
        // SSH indicator
        const sshIcon = tunnel.has_ssh
            ? `<span class="text-success" title="PID: ${tunnel.ssh_pid}"><i class="fas fa-check-circle"></i></span>` 
            : '<span class="text-danger"><i class="fas fa-times-circle"></i></span>';
        
        // Nginx indicator  
        const nginxIcon = tunnel.has_nginx
            ? '<span class="text-success"><i class="fas fa-check-circle"></i></span>' 
            : '<span class="text-danger"><i class="fas fa-times-circle"></i></span>';
        
        // Action button
        let actions = '';
        if (tunnel.has_ssh) {
            actions += `<button class="btn btn-sm btn-danger me-1" data-tunnel-action="kill" data-pid="${tunnel.ssh_pid}" title="Kill SSH tunnel">
                         <i class="fas fa-skull-crossbones"></i>
                       </button>`;
        }
        
        const rowClass = tunnel.is_zombie ? 'table-danger' : 
                        (!tunnel.has_ssh || !tunnel.has_nginx) && tunnel.status === 'active' ? 'table-warning' : '';
        
        return `
            <tr class="${rowClass}">
                <td><span class="badge bg-secondary">#${tunnel.session_id}</span></td>
                <td>
                    <div class="fw-bold">FW ${tunnel.firewall_id || '?'}</div>
                </td>
                <td>
                    <div><span class="badge bg-info">SSH: ${tunnel.tunnel_port}</span></div>
                    <div><span class="badge bg-primary">HTTPS: ${tunnel.https_port}</span></div>
                </td>
                <td>${statusBadge}</td>
                <td>${age} min</td>
                <td class="text-center">${sshIcon}</td>
                <td class="text-center">${nginxIcon}</td>
                <td>${actions || '<span class="text-muted">-</span>'}</td>
            </tr>
        `;
    }).join('');
}

async function resetAllTunnels() {
    // The click event, captured before the confirmation dialog (window.event is gone after an await).
    const event = window.event;
    if (!(await opnmgrConfirm('⚠️ MASTER RESET - This will:\n\n' +
                 '• Kill ALL SSH tunnels (via kill -9)\n' +
                 '• Remove ALL nginx tunnel configs\n' +
                 '• Close ALL sessions in database\n' +
                 '• Clear firewall tunnel ports\n\n' +
                 '⚠️ Users will be disconnected from firewall UIs!\n\n' +
                 'Continue?'))) {
        return;
    }
    
    const btn = event.target.closest('button');
    const originalHtml = btn.innerHTML;
    btn.disabled = true;
    btn.innerHTML = '<i class="fas fa-spinner fa-spin me-2"></i>Resetting...';
    
    fetch('/api/tunnel_reset.php', {
        method: 'POST',
        headers: {'X-CSRF-Token': csrfToken, 'Content-Type': 'application/x-www-form-urlencoded'},
        body: 'action=reset_all'
    })
        .then(response => response.json())
        .then(data => {
            btn.disabled = false;
            btn.innerHTML = originalHtml;
            
            if (data.success) {
                const log = data.log.join('\n');
                alert('✓ MASTER RESET COMPLETE\n\n' + log);
                loadTunnelData();
            } else {
                alert('Error: ' + data.error);
            }
        })
        .catch(error => {
            console.error('Error:', error);
            alert('Failed to reset tunnels');
        })
        .finally(() => {
            btn.disabled = false;
            btn.innerHTML = originalHtml;
        });
}

async function cleanupZombies() {
    // The click event, captured before the confirmation dialog (window.event is gone after an await).
    const event = window.event;
    if (!(await opnmgrConfirm('Clean up zombie tunnels only?\n\n' +
                 'This will kill SSH tunnels that have no active session in the database.'))) {
        return;
    }
    
    const btn = event.target.closest('button');
    const originalHtml = btn.innerHTML;
    btn.disabled = true;
    btn.innerHTML = '<i class="fas fa-spinner fa-spin me-2"></i>Cleaning...';
    
    // Get current status first
    fetch('/api/tunnel_reset.php?action=status')
        .then(response => response.json())
        .then(data => {
            if (!data.success) {
                throw new Error('Failed to get tunnel status');
            }
            
            const zombies = data.data.ssh_tunnels.filter(t => t.is_zombie);
            if (zombies.length === 0) {
                alert('✓ No zombie tunnels found! System is clean.');
                btn.disabled = false;
                btn.innerHTML = originalHtml;
                return;
            }
            
            // Kill each zombie
            let killed = 0;
            const promises = zombies.map(tunnel => 
                fetch('/api/tunnel_reset.php', {
                    method: 'POST',
                    headers: {'X-CSRF-Token': csrfToken, 'Content-Type': 'application/x-www-form-urlencoded'},
                    body: `action=kill_tunnel&pid=${tunnel.pid}`
                })
                .then(response => response.json())
                .then(result => {
                    if (result.success) killed++;
                    return result;
                })
            );
            
            Promise.all(promises).then(() => {
                alert(`✓ Zombie Cleanup Complete\n\nKilled ${killed} of ${zombies.length} zombie tunnels`);
                loadTunnelData();
                btn.disabled = false;
                btn.innerHTML = originalHtml;
            });
        })
        .catch(error => {
            console.error('Error:', error);
            alert('Failed to cleanup zombies: ' + error.message);
            btn.disabled = false;
            btn.innerHTML = originalHtml;
        });
}

async function killTunnel(pid) {
    if (!(await opnmgrConfirm(`Kill SSH tunnel (PID ${pid})?`))) {
        return;
    }
    
    fetch('/api/tunnel_reset.php', {
        method: 'POST',
        headers: {'X-CSRF-Token': csrfToken, 'Content-Type': 'application/x-www-form-urlencoded'},
        body: `action=kill_tunnel&pid=${pid}`
    })
        .then(response => response.json())
        .then(data => {
            if (data.success) {
                loadTunnelData();
            } else {
                alert('Error: ' + data.error);
            }
        })
        .catch(error => {
            console.error('Error:', error);
            alert('Network error');
        });
}


// Auto-refresh when modal is open
document.getElementById('tunnelManagementModal')?.addEventListener('shown.bs.modal', function() {
    loadTunnelData();
    tunnelRefreshInterval = opnmgrEvery(loadTunnelData, 5000);
});

document.getElementById('tunnelManagementModal')?.addEventListener('hidden.bs.modal', function() {
    if (tunnelRefreshInterval) {
        clearInterval(tunnelRefreshInterval);
        tunnelRefreshInterval = null;
    }
});

// Tunnel Management buttons, including the per-tunnel Kill buttons rendered into the table on every refresh.
document.addEventListener('click', function (e) {
    const btn = e.target.closest('[data-tunnel-action]');
    if (!btn) return;
    switch (btn.dataset.tunnelAction) {
        case 'refresh': loadTunnelData(); break;
        case 'reset-all': resetAllTunnels(); break;
        case 'cleanup-zombies': cleanupZombies(); break;
        case 'kill': killTunnel(Number(btn.dataset.pid)); break;
    }
});
</script>

<?php include __DIR__ . "/inc/footer.php"; ?>
                html += 'No active licenses found.';
