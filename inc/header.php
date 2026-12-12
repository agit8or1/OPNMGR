<?php
// Security headers
header('X-Content-Type-Options: nosniff');
header('X-Frame-Options: DENY');
header('X-XSS-Protection: 1; mode=block');
header('Referrer-Policy: strict-origin-when-cross-origin');
header('Content-Security-Policy: default-src \'self\'; script-src \'self\' \'unsafe-inline\' https://cdn.jsdelivr.net https://cdnjs.cloudflare.com; style-src \'self\' \'unsafe-inline\' https://cdn.jsdelivr.net https://cdnjs.cloudflare.com https://fonts.googleapis.com; font-src \'self\' https://fonts.gstatic.com https://cdnjs.cloudflare.com; img-src \'self\' data: https://picsum.photos https://*.tile.openstreetmap.org; connect-src \'self\' https://cdn.jsdelivr.net https://cdnjs.cloudflare.com;');

require_once __DIR__ . '/auth.php';

// Load settings from DB
$brandNameOverride = 'OPNManager';
$logoOverride = '';
$themeOverride = 'dark';

try {
    if (file_exists(__DIR__ . '/db.php')) {
        require_once __DIR__ . '/db.php';
        if (isset($DB)) {
            $rows = $DB->query('SELECT `name`,`value` FROM settings')->fetchAll(PDO::FETCH_KEY_PAIR);
            if (!empty($rows['brand_name'])) $brandNameOverride = $rows['brand_name'];
            // Uploaded logo (served by branding_logo.php) or a shipped image
            // named by the older `logo` setting; see inc/branding.php.
            require_once __DIR__ . '/branding.php';
            $logoOverride = (string)branding_logo_url($rows);
            // Map legacy themes to dark/light
            if (!empty($rows['theme'])) {
                $themeOverride = ($rows['theme'] === 'light' || $rows['theme'] === 'arctic-white') ? 'light' : 'dark';
            }
        }
    }
} catch (Exception $e) {
    // ignore DB errors in header
}

$logged = isLoggedIn();
$brandName = $brandNameOverride;
$theme = $themeOverride;
$logo = $logoOverride;

// Active page detection
$currentPage = basename($_SERVER['PHP_SELF'] ?? '');
function isActive($page) {
    global $currentPage;
    if (is_array($page)) return in_array($currentPage, $page) ? 'active' : '';
    return $currentPage === $page ? 'active' : '';
}
?>
<!doctype html>
<html data-theme="<?php echo $theme ?>" data-bs-theme="<?php echo $theme ?>">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width,initial-scale=1">
  <title><?php echo htmlentities($brandName) ?></title>
  <link href="https://cdn.jsdelivr.net/npm/bootstrap@5.3.8/dist/css/bootstrap.min.css" rel="stylesheet">
  <link href="https://cdnjs.cloudflare.com/ajax/libs/font-awesome/6.7.2/css/all.min.css" rel="stylesheet">
  <link href="https://fonts.googleapis.com/css2?family=Inter:wght@300;400;500;600;700&display=swap" rel="stylesheet">
  <link href="/assets/css/app.css" rel="stylesheet">
  <script src="/assets/js/theme.js"></script>
</head>
<body data-sidebar-pinned="false">

<?php if ($logged): ?>
<!-- ========== TOP HEADER BAR ========== -->
<header class="app-header">
  <div class="header-left">
    <button class="hamburger-btn" id="hamburger-btn" aria-label="Toggle menu">
      <i class="fas fa-bars"></i>
    </button>
    <a class="header-brand" href="/dashboard.php">
      <?php if ($logo !== ''): ?>
        <img src="<?php echo htmlentities($logo) ?>" alt="Logo" class="logo-header">
      <?php else: ?>
        <span class="brand-icon"><i class="fas fa-shield-halved"></i></span>
      <?php endif; ?>
      <span class="brand-name"><?php echo htmlentities($brandName) ?></span>
      <span class="brand-version" title="OPNManager <?php echo htmlspecialchars(APP_VERSION); ?> (<?php echo htmlspecialchars(APP_VERSION_DATE); ?>)">v<?php echo htmlspecialchars(APP_VERSION); ?></span>
    </a>
  </div>
  <div class="header-right">
    <button class="theme-toggle" id="theme-toggle" onclick="toggleTheme()" title="Toggle theme">
      <i class="fas fa-sun"></i>
    </button>
    <form class="opnmgr-search me-3" action="/search.php" method="get" autocomplete="off" role="search">
      <div class="position-relative">
        <i class="fas fa-magnifying-glass opnmgr-search-icon"></i>
        <input type="text" name="q" id="globalSearch" class="form-control form-control-sm opnmgr-search-input"
               placeholder="Search fleet&hellip;  customer:Acme  tag:critical  192.168.22.0/24"
               aria-label="Search the managed fleet">
        <div id="globalSearchResults" class="opnmgr-search-results d-none"></div>
      </div>
    </form>

    <div class="dropdown">
      <button class="user-dropdown" data-bs-toggle="dropdown" aria-expanded="false">
        <span class="user-avatar"><?php echo strtoupper(substr($_SESSION['username'] ?? 'U', 0, 1)) ?></span>
        <span class="user-name"><?php echo htmlentities($_SESSION['username'] ?? '') ?></span>
        <i class="fas fa-chevron-down" style="font-size:0.6rem;color:var(--text-muted)"></i>
      </button>
      <ul class="dropdown-menu dropdown-menu-end">
        <li class="dropdown-header small">
          Signed in as <strong><?php echo htmlentities($_SESSION['username'] ?? '') ?></strong><br>
          <span class="badge bg-<?php echo function_exists('role_badge_class') ? role_badge_class(current_role()) : 'secondary'; ?>">
            <?php echo htmlspecialchars(function_exists('role_label') ? role_label(current_role()) : ''); ?>
          </span>
        </li>
        <li><hr class="dropdown-divider"></li>
        <li><a class="dropdown-item" href="/profile.php"><i class="fas fa-user me-2"></i>Profile</a></li>
        <li><a class="dropdown-item" href="/twofactor_setup.php"><i class="fas fa-shield-halved me-2"></i>Two-Factor Auth</a></li>
        <li><hr class="dropdown-divider"></li>
        <li><a class="dropdown-item" href="/logout.php"><i class="fas fa-sign-out-alt me-2"></i>Logout</a></li>
      </ul>
    </div>
  </div>
</header>

<!-- ========== COLLAPSIBLE SIDEBAR ========== -->
<aside class="app-sidebar" id="sidebar">
  <div class="sidebar-inner">
    <!-- Pin button -->
    <div class="sidebar-pin-wrap">
      <button class="sidebar-pin" id="sidebar-pin" title="Pin sidebar">
        <i class="fas fa-thumbtack"></i>
      </button>
    </div>

    <!-- MAIN section -->
    <div class="sidebar-section">
      <div class="sidebar-section-label">Main</div>
      <a class="sidebar-item <?php echo isActive('search.php') ?>" href="/search.php">
        <span class="sidebar-icon"><i class="fas fa-magnifying-glass"></i></span>
        <span class="sidebar-label">Search</span>
      </a>
      <a class="sidebar-item <?php echo isActive('dashboard.php') ?>" href="/dashboard.php">
        <span class="sidebar-icon"><i class="fas fa-chart-pie"></i></span>
        <span class="sidebar-label">Dashboard</span>
      </a>
      <a class="sidebar-item <?php echo isActive(['firewalls.php','firewall_view.php','firewall_details.php','firewall_edit.php']) ?>" href="/firewalls.php">
        <span class="sidebar-icon"><i class="fas fa-network-wired"></i></span>
        <span class="sidebar-label">Firewalls</span>
      </a>
      <a class="sidebar-item <?php echo isActive('customers.php') ?>" href="/customers.php">
        <span class="sidebar-icon"><i class="fas fa-building"></i></span>
        <span class="sidebar-label">Customers</span>
      </a>
      <a class="sidebar-item <?php echo isActive('manage_tags_ui.php') ?>" href="/manage_tags_ui.php">
        <span class="sidebar-icon"><i class="fas fa-tags"></i></span>
        <span class="sidebar-label">Tags</span>
      </a>
      <a class="sidebar-item <?php echo isActive(['add_firewall_page.php','add_firewall.php','enroll_firewall_new.php']) ?>" href="/add_firewall_page.php">
        <span class="sidebar-icon"><i class="fas fa-plus-circle"></i></span>
        <span class="sidebar-label">Add Firewall</span>
      </a>
    </div>

    <!-- MONITORING section -->
    <div class="sidebar-section">
      <div class="sidebar-section-label">Monitoring</div>
      <?php if (function_exists('can') && can('alert.view')): ?>
      <a class="sidebar-item <?php echo isActive('incidents.php') ?>" href="/incidents.php">
        <span class="sidebar-icon"><i class="fas fa-bell"></i></span>
        <span class="sidebar-label">Incidents</span>
      </a>
      <?php endif; ?>
      <?php if (function_exists('can') && can('maintenance.manage')): ?>
      <a class="sidebar-item <?php echo isActive('maintenance.php') ?>" href="/maintenance.php">
        <span class="sidebar-icon"><i class="fas fa-screwdriver-wrench"></i></span>
        <span class="sidebar-label">Maintenance</span>
      </a>
      <?php endif; ?>
      <a class="sidebar-item <?php echo isActive(['alerts.php','alert_history.php']) ?>" href="/alerts.php">
        <span class="sidebar-icon"><i class="fas fa-bell"></i></span>
        <span class="sidebar-label">Alerts</span>
      </a>
      <a class="sidebar-item <?php echo isActive('network_tools.php') ?>" href="/network_tools.php">
        <span class="sidebar-icon"><i class="fas fa-stethoscope"></i></span>
        <span class="sidebar-label">Network Tools</span>
      </a>
      <a class="sidebar-item <?php echo isActive('security_scan.php') ?>" href="/security_scan.php">
        <span class="sidebar-icon"><i class="fas fa-shield-virus"></i></span>
        <span class="sidebar-label">Security Scan</span>
      </a>
    </div>

    <!-- ACCOUNT section -->
    <?php if (function_exists('can') && can('security.view')): ?>
    <div class="sidebar-section">
      <div class="sidebar-section-label">Security Center</div>
      <a class="sidebar-item <?php echo isActive('security_center.php') ?>" href="/security_center.php">
        <i class="fas fa-shield-halved"></i>
        <span>Security Overview</span>
      </a>
      <a class="sidebar-item <?php echo isActive('security_reputation.php') ?>" href="/security_reputation.php">
        <i class="fas fa-ban"></i>
        <span>IP Reputation</span>
      </a>
      <a class="sidebar-item <?php echo isActive('security_geo.php') ?>" href="/security_geo.php">
        <i class="fas fa-earth-americas"></i>
        <span>Geographic Restrictions</span>
      </a>
      <a class="sidebar-item <?php echo isActive('security_feeds.php') ?>" href="/security_feeds.php">
        <i class="fas fa-rss"></i>
        <span>Threat Intelligence</span>
      </a>
      <a class="sidebar-item <?php echo isActive('security_lookup.php') ?>" href="/security_lookup.php">
        <i class="fas fa-magnifying-glass"></i>
        <span>IP Lookup</span>
      </a>
    </div>
    <?php endif; ?>

    <div class="sidebar-section">
      <div class="sidebar-section-label">Account</div>
      <a class="sidebar-item <?php echo isActive('profile.php') ?>" href="/profile.php">
        <span class="sidebar-icon"><i class="fas fa-user-circle"></i></span>
        <span class="sidebar-label">Profile</span>
      </a>
      <a class="sidebar-item <?php echo isActive('twofactor_setup.php') ?>" href="/twofactor_setup.php">
        <span class="sidebar-icon"><i class="fas fa-mobile-alt"></i></span>
        <span class="sidebar-label">2FA Setup</span>
      </a>
      <?php if (function_exists('can') && can('firewall.view')): ?>
      <a class="sidebar-item <?php echo isActive('fleet_updates.php') ?>" href="/fleet_updates.php">
        <span class="sidebar-icon"><i class="fas fa-rocket"></i></span>
        <span class="sidebar-label">Fleet Updates</span>
      </a>
      <?php endif; ?>
      <?php if (function_exists('can') && can('customer.view')): ?>
      <a class="sidebar-item <?php echo isActive('customer_checks.php') ?>" href="/customer_checks.php">
        <span class="sidebar-icon"><i class="fas fa-route"></i></span>
        <span class="sidebar-label">Customer Checks</span>
      </a>
      <?php endif; ?>
      <?php if (function_exists('can') && can('bulk.operate')): ?>
      <a class="sidebar-item <?php echo isActive('bulk_operations.php') ?>" href="/bulk_operations.php">
        <span class="sidebar-icon"><i class="fas fa-layer-group"></i></span>
        <span class="sidebar-label">Bulk Ops</span>
      </a>
      <?php endif; ?>
      <?php if (function_exists('can') && can('config.search')): ?>
      <a class="sidebar-item <?php echo isActive('config_search.php') ?>" href="/config_search.php">
        <span class="sidebar-icon"><i class="fas fa-file-magnifying-glass"></i></span>
        <span class="sidebar-label">Config Search</span>
      </a>
      <?php endif; ?>
      <?php if (function_exists('can') && can('health.view')): ?>
      <a class="sidebar-item <?php echo isActive('firewall_health.php') ?>" href="/firewall_health.php">
        <span class="sidebar-icon"><i class="fas fa-heart-pulse"></i></span>
        <span class="sidebar-label">Health</span>
      </a>
      <?php endif; ?>
      <?php if (function_exists('can') && can('drift.view')): ?>
      <a class="sidebar-item <?php echo isActive('config_drift.php') ?>" href="/config_drift.php">
        <span class="sidebar-icon"><i class="fas fa-code-compare"></i></span>
        <span class="sidebar-label">Config Drift</span>
      </a>
      <?php endif; ?>
      <?php if (function_exists('can') && can('platform.view')): ?>
      <a class="sidebar-item <?php echo isActive(['platform_compatibility.php','firewall_capabilities.php']) ?>" href="/platform_compatibility.php">
        <span class="sidebar-icon"><i class="fas fa-puzzle-piece"></i></span>
        <span class="sidebar-label">Compatibility</span>
      </a>
      <?php endif; ?>
      <?php if (function_exists('can') && can('template.view')): ?>
      <a class="sidebar-item <?php echo isActive(['policy_templates.php','policy_template.php','policy_deploy.php','policy_compliance.php']) ?>" href="/policy_templates.php">
        <span class="sidebar-icon"><i class="fas fa-clone"></i></span>
        <span class="sidebar-label">Policy Templates</span>
      </a>
      <?php endif; ?>
      <?php if (function_exists('can') && can('vpn.view')): ?>
      <a class="sidebar-item <?php echo isActive(['vpn_topology.php','vpn_diagnostics.php']) ?>" href="/vpn_topology.php">
        <span class="sidebar-icon"><i class="fas fa-diagram-project"></i></span>
        <span class="sidebar-label">VPN Topology</span>
      </a>
      <?php endif; ?>
      <?php if (function_exists('can') && can('report.view')): ?>
      <a class="sidebar-item <?php echo isActive(['customer_reports.php','customer_report.php']) ?>" href="/customer_reports.php">
        <span class="sidebar-icon"><i class="fas fa-file-contract"></i></span>
        <span class="sidebar-label">Customer Reports</span>
      </a>
      <?php endif; ?>
      <?php if (function_exists('can') && can('integration.view')): ?>
      <a class="sidebar-item <?php echo isActive(['integrations.php','integration_routes.php','integration_deliveries.php','integration_tickets.php']) ?>" href="/integrations.php">
        <span class="sidebar-icon"><i class="fas fa-plug"></i></span>
        <span class="sidebar-label">Integrations</span>
      </a>
      <?php endif; ?>
      <?php if (function_exists('can') && can('connect.view')): ?>
      <a class="sidebar-item <?php echo isActive('connected_applications.php') ?>" href="/connected_applications.php">
        <span class="sidebar-icon"><i class="fas fa-link"></i></span>
        <span class="sidebar-label">Connected Applications</span>
      </a>
      <?php endif; ?>
      <?php if (function_exists('can') && can('audit.view')): ?>
      <a class="sidebar-item <?php echo isActive('audit_log.php') ?>" href="/audit_log.php">
        <span class="sidebar-icon"><i class="fas fa-clipboard-list"></i></span>
        <span class="sidebar-label">Audit Log</span>
      </a>
      <?php endif; ?>
      <a class="sidebar-item <?php echo isActive(['documentation.php','doc_viewer.php']) ?>" href="/doc_viewer.php?page=documentation">
        <span class="sidebar-icon"><i class="fas fa-book"></i></span>
        <span class="sidebar-label">Documentation</span>
      </a>
    </div>

    <?php
    // Each entry is gated on the capability it needs rather than on isAdmin(),
    // so a technician sees the operational tools they can actually use and a
    // read-only user is not shown links that would only 403.
    $show_admin_section = function_exists('can') && (
        can('user.manage') || can('settings.manage') || can('command.view')
        || can('health.view') || can('system.maintenance')
    );
    ?>
    <?php if ($show_admin_section): ?>
    <!-- ADMIN / OPERATIONS section -->
    <div class="sidebar-section">
      <?php
      // The admin section carries ten entries, which on a sidebar that already
      // has twenty above it is most of the scrolling. They are grouped rather
      // than removed: everything is still one click away, but the list is not
      // ten items long until you want it to be.
      //
      // It opens by itself when you are already on one of its pages, so
      // navigating into the section never leaves you looking at a collapsed
      // group containing the page you are on.
      $admin_pages = [
          'users.php', 'settings.php', 'branding.php', 'smtp_settings.php',
          'proxy_settings.php', 'settings_tasks.php', 'ai_settings.php',
          'logs.php', 'nginx_logs.php', 'admin_queue.php', 'health_monitor.php',
          'system_update.php', 'system_backup.php', 'about.php',
      ];
      $admin_open = in_array(basename($_SERVER['PHP_SELF'] ?? ''), $admin_pages, true);
      $admin_label = can('settings.manage') ? 'Admin' : 'Operations';
      ?>
      <button type="button" class="sidebar-item sidebar-group-toggle<?php echo $admin_open ? ' is-open' : ''; ?>"
              id="adminGroupToggle" aria-expanded="<?php echo $admin_open ? 'true' : 'false'; ?>"
              aria-controls="adminGroup">
        <span class="sidebar-icon"><i class="fas fa-screwdriver-wrench"></i></span>
        <span class="sidebar-label"><?php echo htmlspecialchars($admin_label); ?></span>
        <span class="sidebar-chevron"><i class="fas fa-chevron-down"></i></span>
      </button>
      <div class="sidebar-group<?php echo $admin_open ? ' is-open' : ''; ?>" id="adminGroup">
      <div class="sidebar-group-inner">
      <?php if (can('user.manage')): ?>
      <a class="sidebar-item <?php echo isActive('users.php') ?>" href="/users.php">
        <span class="sidebar-icon"><i class="fas fa-users"></i></span>
        <span class="sidebar-label">Users</span>
      </a>
      <?php endif; ?>
      <?php if (can('settings.manage')): ?>
      <?php
      // Settings is a destination, not a menu. Its sub-pages - General, AI
      // Analysis, Health, Update, Backup - are cards on the settings page itself,
      // where they can carry a description of what each one does. A sidebar
      // dropdown could only ever show their names.
      ?>
      <a class="sidebar-item <?php echo isActive(['settings.php','branding.php','smtp_settings.php','proxy_settings.php','ai_settings.php','health_monitor.php','system_update.php','system_backup.php']) ?>" href="/settings.php">
        <span class="sidebar-icon"><i class="fas fa-sliders-h"></i></span>
        <span class="sidebar-label">Settings</span>
      </a>
      <a class="sidebar-item <?php echo isActive('settings_tasks.php') ?>" href="/settings_tasks.php">
        <span class="sidebar-icon"><i class="fas fa-clock"></i></span>
        <span class="sidebar-label">Scheduled Jobs</span>
      </a>
      <a class="sidebar-item <?php echo isActive(['logs.php','nginx_logs.php']) ?>" href="/logs.php">
        <span class="sidebar-icon"><i class="fas fa-list-alt"></i></span>
        <span class="sidebar-label">Logs</span>
      </a>
      <?php endif; ?>
      <?php if (can('command.view')): ?>
      <a class="sidebar-item <?php echo isActive('admin_queue.php') ?>" href="/admin_queue.php">
        <span class="sidebar-icon"><i class="fas fa-tasks"></i></span>
        <span class="sidebar-label">Queue</span>
      </a>
      <?php endif; ?>
      <a class="sidebar-item <?php echo isActive('about.php') ?>" href="/about.php">
        <span class="sidebar-icon"><i class="fas fa-info-circle"></i></span>
        <span class="sidebar-label">About</span>
      </a>
      </div><!-- /.sidebar-group-inner -->
      </div><!-- /#adminGroup -->
    </div>
    <?php endif; ?>

    <!-- Sidebar footer -->
    <div class="sidebar-footer">
      <a class="sidebar-item" href="/support_project.php">
        <span class="sidebar-icon"><i class="fas fa-heart heart-pulse" style="color:var(--danger)"></i></span>
        <span class="sidebar-label">Support</span>
      </a>
    </div>
  </div>
</aside>

<!-- Sidebar backdrop for mobile -->
<div class="sidebar-backdrop" id="sidebar-backdrop"></div>

<!-- ========== MAIN CONTENT ========== -->
<main class="app-content">

<?php
// Alerts that are raised but never delivered are worse than no alerting, since
// the operator believes they are covered. This installation sent 911 failed
// notifications and not one successful delivery before anything said so, and
// the only trace was a log file. A broken email path cannot email anyone about
// being broken, so it is reported here.
//
// Administrators only: it names configuration, and it is the account that can
// act on it.
if (function_exists('can') && can('settings.manage')) {
    require_once __DIR__ . '/notification_health.php';
    require_once __DIR__ . '/agent_signing_status.php';
    require_once __DIR__ . '/crypto.php';
    try {
        $opnmgr_delivery_banner = notification_health_banner();
        if ($opnmgr_delivery_banner !== '') {
            echo '<div class="container-fluid pt-3">' . $opnmgr_delivery_banner . '</div>';
        }

        // A signing policy the fleet cannot satisfy refuses every check-in.
        // The interface still works when that happens, so this banner is the
        // route back - which is why the policy is reported rather than
        // silently downgraded.
        $opnmgr_signing_banner = agent_signing_banner();
        if ($opnmgr_signing_banner !== '') {
            echo '<div class="container-fluid pt-3">' . $opnmgr_signing_banner . '</div>';
        }

        // Without a usable master key - unset, malformed, or no sodium
        // extension - new secrets are refused (3.80.3; before that they were
        // written in plaintext) and agents, SSH keys, two-factor and mail/AI
        // credentials cannot be set up. Each cause gets its own fix.
        if (function_exists('opnmgr_crypto_status')) {
            $opnmgr_crypto = opnmgr_crypto_status();
            if (!$opnmgr_crypto['ok']) {
                $opnmgr_crypto_title = [
                    'missing_key'   => 'No master key is configured.',
                    'malformed_key' => 'The master key is invalid.',
                    'no_sodium'     => 'Secrets cannot be encrypted.',
                ][$opnmgr_crypto['reason']] ?? 'Secrets cannot be encrypted.';
                echo '<div class="container-fluid pt-3"><div class="alert alert-danger mb-0">'
                   . '<i class="fas fa-key me-2"></i><strong>' . htmlspecialchars($opnmgr_crypto_title, ENT_QUOTES) . '</strong> '
                   . htmlspecialchars($opnmgr_crypto['message'], ENT_QUOTES) . ' '
                   . 'Until then OPNManager refuses to store new firewall API keys, SSH keys, TOTP secrets and mail/AI credentials. '
                   . 'Once it is fixed, back up <code>.env</code> and run <code>php scripts/encrypt_secrets.php</code> '
                   . 'to encrypt anything stored in plaintext before.</div></div>';
            }
        }
    } catch (Throwable $e) {
        // A warning banner must never be able to take the page down.
        error_log('OPNMGR: notification health banner failed: ' . $e->getMessage());
    }
}
?>

<?php else: ?>
<!-- Not logged in - no sidebar/header, just content -->
<main class="app-content-full">
<?php endif; ?>

<style>
.opnmgr-search { width: 380px; max-width: 38vw; }
.opnmgr-search-input { padding-left: 30px; }
.opnmgr-search-icon {
  position: absolute; left: 10px; top: 50%; transform: translateY(-50%);
  font-size: .75rem; color: var(--text-muted, #9aa0a6); pointer-events: none;
}
.opnmgr-search-results {
  position: absolute; top: calc(100% + 4px); left: 0; right: 0; z-index: 1050;
  max-height: 70vh; overflow-y: auto; border-radius: 8px;
  background: var(--bg-surface, #1a1d23);
  border: 1px solid var(--border, rgba(255,255,255,.12));
  box-shadow: 0 8px 28px rgba(0,0,0,.45);
}
.opnmgr-search-results .sr-group {
  padding: 6px 12px; font-size: .7rem; text-transform: uppercase; letter-spacing: .04em;
  color: var(--text-muted, #9aa0a6); border-bottom: 1px solid var(--border, rgba(255,255,255,.08));
}
.opnmgr-search-results a {
  display: flex; justify-content: space-between; gap: 10px; align-items: center;
  padding: 8px 12px; text-decoration: none; color: inherit; font-size: .85rem;
}
.opnmgr-search-results a:hover, .opnmgr-search-results a.active { background: rgba(255,255,255,.07); }
.opnmgr-search-results .sr-meta { font-size: .75rem; color: var(--text-muted, #9aa0a6); white-space: nowrap; }
.sr-dot { width: 8px; height: 8px; border-radius: 50%; display: inline-block; margin-right: 6px; }
@media (max-width: 992px) { .opnmgr-search { display: none; } }
</style>
<script>
// Admin group collapse. The open state is remembered per browser, except that a
// page inside the group always renders it open - PHP decides that, so the group
// is correct before any script runs and never flashes shut on the page you are
// looking at.
(function () {
  // One implementation for every collapsible sidebar group. PHP decides whether
  // a group starts open - it is open on its own pages - and that decision wins
  // over the remembered state, so the group containing the page you are looking
  // at is never shut.
  [
    { toggle: 'adminGroupToggle', group: 'adminGroup', key: 'opnmgr-admin-group' }
  ].forEach(function (cfg) {
    var toggle = document.getElementById(cfg.toggle);
    var group  = document.getElementById(cfg.group);
    if (!toggle || !group) return;

    var openedByServer = group.classList.contains('is-open');

    if (!openedByServer) {
      try {
        if (localStorage.getItem(cfg.key) === 'open') {
          group.classList.add('is-open');
          toggle.classList.add('is-open');
          toggle.setAttribute('aria-expanded', 'true');
        }
      } catch (e) { /* private mode, blocked storage: leave it closed */ }
    }

    toggle.addEventListener('click', function () {
      var open = group.classList.toggle('is-open');
      toggle.classList.toggle('is-open', open);
      toggle.setAttribute('aria-expanded', open ? 'true' : 'false');
      try { localStorage.setItem(cfg.key, open ? 'open' : 'closed'); } catch (e) {}
    });
  });
})();

(function () {
  var input = document.getElementById('globalSearch');
  var panel = document.getElementById('globalSearchResults');
  if (!input || !panel) return;

  var timer = null, controller = null;

  function esc(s) {
    return String(s == null ? '' : s).replace(/[&<>"']/g, function (c) {
      return { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c];
    });
  }

  function hide() { panel.classList.add('d-none'); panel.innerHTML = ''; }

  function render(data) {
    var html = '';
    if (data.customers && data.customers.length) {
      html += '<div class="sr-group">Customers</div>';
      data.customers.forEach(function (c) {
        html += '<a href="' + esc(c.url) + '"><span><i class="fas fa-building me-2"></i>' +
                esc(c.name) + '</span><span class="sr-meta">' + c.count + ' firewalls</span></a>';
      });
    }
    if (data.sites && data.sites.length) {
      html += '<div class="sr-group">Sites</div>';
      data.sites.forEach(function (s) {
        html += '<a href="' + esc(s.url) + '"><span><i class="fas fa-location-dot me-2"></i>' +
                esc(s.customer) + ' / ' + esc(s.name) + '</span><span class="sr-meta">' +
                s.count + ' firewalls</span></a>';
      });
    }
    if (data.firewalls && data.firewalls.length) {
      html += '<div class="sr-group">Firewalls' +
              (data.total > data.firewalls.length ? ' (' + data.firewalls.length + ' of ' + data.total + ')' : '') +
              '</div>';
      data.firewalls.forEach(function (f) {
        var colour = f.status === 'online' ? '#22c55e' : '#ef4444';
        var where = [f.customer, f.site].filter(Boolean).join(' / ');
        html += '<a href="' + esc(f.url) + '"><span><span class="sr-dot" style="background:' + colour + '"></span>' +
                esc(f.hostname) + (where ? ' <span class="sr-meta">' + esc(where) + '</span>' : '') +
                '</span><span class="sr-meta">' + esc(f.wan_ip || '') + '</span></a>';
      });
    }
    if (!html) {
      html = '<div class="sr-group">No matches</div>';
    } else if (data.total > (data.firewalls || []).length) {
      html += '<a href="/search.php?q=' + encodeURIComponent(input.value) +
              '"><span><i class="fas fa-arrow-right me-2"></i>See all ' + data.total + ' results</span></a>';
    }
    panel.innerHTML = html;
    panel.classList.remove('d-none');
  }

  input.addEventListener('input', function () {
    var q = input.value.trim();
    if (timer) clearTimeout(timer);
    if (q.length < 2) { hide(); return; }

    timer = setTimeout(function () {
      // Abort the previous request so a slow early query cannot overwrite the
      // results of a later one.
      if (controller) controller.abort();
      controller = new AbortController();

      fetch('/api/search.php?q=' + encodeURIComponent(q), {
        signal: controller.signal,
        headers: { 'X-Requested-With': 'XMLHttpRequest' }
      })
        .then(function (r) { return r.ok ? r.json() : null; })
        .then(function (d) { if (d && d.success) render(d); })
        .catch(function () { /* aborted or offline */ });
    }, 200);
  });

  input.addEventListener('keydown', function (e) { if (e.key === 'Escape') hide(); });
  document.addEventListener('click', function (e) {
    if (!panel.contains(e.target) && e.target !== input) hide();
  });

  // "/" focuses search, the way most fleet tools behave.
  document.addEventListener('keydown', function (e) {
    if (e.key === '/' && !/^(INPUT|TEXTAREA|SELECT)$/.test(document.activeElement.tagName)) {
      e.preventDefault();
      input.focus();
    }
  });
})();
</script>
