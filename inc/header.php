<?php
// Security headers
header('X-Content-Type-Options: nosniff');
header('X-Frame-Options: DENY');
header('X-XSS-Protection: 1; mode=block');
header('Referrer-Policy: strict-origin-when-cross-origin');
// 3.91.0: every script, stylesheet and font is served from this installation (assets/vendor), so no CDN or font
// host is allowed. Map tiles (3.103.2): exactly the dashboard map's provider, from inc/dashboard/map_tiles.php: by default
// https://tile.openstreetmap.org (plus connect-src for its block check), or the validated host an administrator set.
$opnmgr_tile_src = '';
$opnmgr_tile_connect = '';
try {
    require_once __DIR__ . '/dashboard/map_tiles.php';
    $opnmgr_tile_src = dashboard_map_tile_csp_source();
    $opnmgr_tile_connect = dashboard_map_tile_connect_source();
} catch (Throwable $e) {
    $opnmgr_tile_src = '';
}
// Script policy (inc/csp.php): a nonce per request, no 'unsafe-inline', except on the pages still listed in
// CSP_INLINE_LEGACY_PAGES, which keep 'unsafe-inline' and also get the strict policy as report-only.
require_once __DIR__ . '/csp.php';
[$opnmgr_csp_enforced, $opnmgr_csp_report] = csp_policies(csp_page_is_legacy(), $opnmgr_tile_src, $opnmgr_tile_connect);
header('Content-Security-Policy: ' . $opnmgr_csp_enforced);
if ($opnmgr_csp_report !== null) {
    header('Content-Security-Policy-Report-Only: ' . $opnmgr_csp_report);
}

require_once __DIR__ . '/auth.php';

// Load settings from DB
$brandNameOverride = 'OPNManager';
$logoOverride = '';
$themeOverride = 'dark';

try {
    if (file_exists(__DIR__ . '/db.php')) {
        require_once __DIR__ . '/db.php';
        // $hdrSettingsMap, not $rows (3.112.1): a page that set $rows before including this header had its data
        // replaced by the settings map (policy_compliance.php failed outright; settings.php got undecrypted values).
        if (isset($DB)) {
            $hdrSettingsMap = $DB->query('SELECT `name`,`value` FROM settings')->fetchAll(PDO::FETCH_KEY_PAIR);
            if (!empty($hdrSettingsMap['brand_name'])) $brandNameOverride = $hdrSettingsMap['brand_name'];
            // Uploaded logo (served by branding_logo.php) or a shipped image
            // named by the older `logo` setting; see inc/branding.php.
            require_once __DIR__ . '/branding.php';
            $logoOverride = (string)branding_logo_url($hdrSettingsMap);
            // Map legacy themes to dark/light
            if (!empty($hdrSettingsMap['theme'])) {
                $themeOverride = ($hdrSettingsMap['theme'] === 'light' || $hdrSettingsMap['theme'] === 'arctic-white') ? 'light' : 'dark';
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
$currentPage = basename($_SERVER['SCRIPT_NAME'] ?? ($_SERVER['PHP_SELF'] ?? ''));
function isActive($page) {
    global $currentPage;
    if (is_array($page)) return in_array($currentPage, $page) ? 'active' : '';
    return $currentPage === $page ? 'active' : '';
}
?>
<!doctype html>
<html lang="en" data-theme="<?php echo $theme === 'light' ? 'light' : 'dark' ?>" data-bs-theme="<?php echo $theme === 'light' ? 'light' : 'dark' ?>" data-cs-theme="system" data-density="compact">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width,initial-scale=1">
  <title><?php echo isset($page_title) && $page_title !== '' ? htmlspecialchars(strip_tags((string)$page_title)) . ' - ' : ''; ?><?php echo htmlentities($brandName) ?></title>
  <?php require __DIR__ . '/head_assets.php'; ?>
</head>
<body>
<a class="skip-link" href="#main-content">Skip to content</a>

<?php if ($logged):
  require_once __DIR__ . '/navigation_model.php';
  $opnmgr_nav = opnmgr_nav_visible($currentPage);
  $opnmgr_open_incidents = null;
  if (function_exists('can') && can('alert.view')) {
      try {
          // Scope-aware: a user limited to some customers counts only their incidents.
          require_once __DIR__ . '/alerting.php';
          $opnmgr_open_incidents = (int)(alert_incident_counts()['total_open'] ?? 0);
      } catch (Throwable $e) {
          $opnmgr_open_incidents = null;
      }
  }
  $opnmgr_user = (string)($_SESSION['username'] ?? '');
?>
<!-- ========== Top bar (MSPZero shell, 48px) ========== -->
<header class="app-header" role="banner">
  <div class="header-left">
    <button type="button" class="icon-button nav-toggle" id="nav-toggle" aria-controls="sidebar" aria-expanded="true" aria-label="Collapse navigation">
      <i class="fas fa-bars" aria-hidden="true"></i>
    </button>
    <a class="header-brand" href="/dashboard.php" title="<?php echo htmlspecialchars($brandName . ' ' . APP_VERSION . ' (' . APP_VERSION_DATE . ')'); ?>">
      <?php if ($logo !== ''): ?>
        <img src="<?php echo htmlentities($logo) ?>" alt="" class="logo-header">
      <?php else: ?>
        <span class="brand-icon" aria-hidden="true"><i class="fas fa-shield-halved"></i></span>
      <?php endif; ?>
      <span class="brand-name"><?php echo htmlentities($brandName) ?></span>
    </a>
  </div>
  <form class="header-search" action="/search.php" method="get" autocomplete="off" role="search" aria-label="Fleet">
    <i class="fas fa-magnifying-glass header-search-icon" aria-hidden="true"></i>
    <input type="search" name="q" id="globalSearch" class="form-control form-control-sm"
           placeholder="Search firewalls, customers, sites, IPs  ( / )"
           aria-label="Search firewalls, customers, sites and addresses">
    <div id="globalSearchResults" class="search-results d-none" role="region" aria-label="Search results"></div>
    <span id="globalSearchStatus" class="visually-hidden" role="status" aria-live="polite"></span>
  </form>
  <div class="header-right">
    <?php if ($opnmgr_open_incidents !== null): ?>
    <a class="icon-button header-alerts" href="/incidents.php"
       aria-label="<?php echo $opnmgr_open_incidents ? $opnmgr_open_incidents . ' open incidents' : 'No open incidents'; ?>"
       title="<?php echo $opnmgr_open_incidents ? $opnmgr_open_incidents . ' open incidents' : 'No open incidents'; ?>">
      <i class="fas fa-bell" aria-hidden="true"></i>
      <?php if ($opnmgr_open_incidents): ?><span class="count-badge"><?php echo $opnmgr_open_incidents > 99 ? '99+' : $opnmgr_open_incidents; ?></span><?php endif; ?>
    </a>
    <?php endif; ?>
    <div class="dropdown">
      <button type="button" class="icon-button" data-bs-toggle="dropdown" aria-expanded="false" aria-label="Theme" title="Theme">
        <i class="fas fa-circle-half-stroke" id="theme-current-icon" aria-hidden="true"></i>
      </button>
      <ul class="dropdown-menu dropdown-menu-end" role="menu" aria-label="Theme">
        <li><button type="button" class="dropdown-item" role="menuitemradio" data-theme-choice="light" aria-checked="false"><i class="fas fa-sun fa-fw me-2" aria-hidden="true"></i>Light</button></li>
        <li><button type="button" class="dropdown-item" role="menuitemradio" data-theme-choice="dark" aria-checked="false"><i class="fas fa-moon fa-fw me-2" aria-hidden="true"></i>Dark</button></li>
        <li><button type="button" class="dropdown-item" role="menuitemradio" data-theme-choice="system" aria-checked="false"><i class="fas fa-circle-half-stroke fa-fw me-2" aria-hidden="true"></i>System</button></li>
      </ul>
    </div>
    <div class="dropdown">
      <button type="button" class="user-menu-button" data-bs-toggle="dropdown" aria-expanded="false">
        <span class="visually-hidden">Account menu for <?php echo htmlentities($opnmgr_user) ?></span><span class="user-avatar" aria-hidden="true"><?php echo htmlspecialchars(strtoupper(substr($opnmgr_user ?: 'U', 0, 1))); ?></span>
        <span class="user-name" aria-hidden="true"><?php echo htmlentities($opnmgr_user) ?></span>
        <i class="fas fa-chevron-down user-chevron" aria-hidden="true"></i>
      </button>
      <ul class="dropdown-menu dropdown-menu-end account-menu">
        <li class="dropdown-header">
          <div class="text-truncate">Signed in as <strong><?php echo htmlentities($opnmgr_user) ?></strong></div>
          <span class="status-badge tone-<?php echo function_exists('role_badge_class') ? role_badge_class(current_role()) : 'secondary'; ?>"><?php echo htmlspecialchars(function_exists('role_label') ? role_label(current_role()) : ''); ?></span>
        </li>
        <li><hr class="dropdown-divider"></li>
        <li><a class="dropdown-item" href="/profile.php"><i class="fas fa-user fa-fw me-2" aria-hidden="true"></i>Profile</a></li>
        <li><a class="dropdown-item" href="/twofactor_setup.php"><i class="fas fa-shield-halved fa-fw me-2" aria-hidden="true"></i>Two-factor authentication</a></li>
        <li><hr class="dropdown-divider"></li>
        <li class="dropdown-header">Density</li>
        <li><button type="button" class="dropdown-item" role="menuitemradio" data-density-choice="compact" aria-checked="false"><i class="fas fa-compress fa-fw me-2" aria-hidden="true"></i>Compact</button></li>
        <li><button type="button" class="dropdown-item" role="menuitemradio" data-density-choice="comfortable" aria-checked="false"><i class="fas fa-expand fa-fw me-2" aria-hidden="true"></i>Comfortable</button></li>
        <li><hr class="dropdown-divider"></li>
        <li><a class="dropdown-item" href="/support_project.php"><i class="fas fa-heart fa-fw me-2" aria-hidden="true"></i>Support the project</a></li>
        <li><a class="dropdown-item" href="/about.php"><i class="fas fa-circle-info fa-fw me-2" aria-hidden="true"></i>About <span class="text-muted small">v<?php echo htmlspecialchars(APP_VERSION); ?></span></a></li>
        <li><hr class="dropdown-divider"></li>
        <li><a class="dropdown-item" href="/logout.php"><i class="fas fa-right-from-bracket fa-fw me-2" aria-hidden="true"></i>Sign out</a></li>
      </ul>
    </div>
  </div>
</header>

<!-- ========== Sidebar (232px, 60px collapsed; drawer on phones) ========== -->
<nav class="app-sidebar" id="sidebar" aria-label="Main">
  <div class="sidebar-scroll">
  <?php foreach ($opnmgr_nav as $g): $gid = 'nav-group-' . $g['id']; ?>
    <div class="nav-group<?php echo $g['active'] ? ' is-current' : ''; ?>" data-group="<?php echo htmlspecialchars($g['id']); ?>">
      <button type="button" class="nav-group-toggle" aria-expanded="true" aria-controls="<?php echo $gid; ?>" data-default-open="<?php echo $g['active'] ? '1' : '0'; ?>">
        <span class="nav-icon" aria-hidden="true"><i class="fas <?php echo htmlspecialchars($g['icon']); ?>"></i></span>
        <span class="nav-label"><?php echo htmlspecialchars($g['label']); ?></span>
        <i class="fas fa-chevron-down nav-chevron" aria-hidden="true"></i>
        <span class="nav-tip" role="tooltip"><?php echo htmlspecialchars($g['label']); ?></span>
      </button>
      <ul class="nav-items" id="<?php echo $gid; ?>">
        <?php foreach ($g['items'] as $it): ?>
        <li><a class="nav-entry<?php echo $it['active'] ? ' active' : ''; ?>" href="<?php echo htmlspecialchars($it['href']); ?>"<?php echo $it['active'] ? ' aria-current="page"' : ''; ?>>
          <span class="nav-icon" aria-hidden="true"><i class="fas <?php echo htmlspecialchars($it['icon']); ?>"></i></span>
          <span class="nav-label"><?php echo htmlspecialchars($it['label']); ?></span>
        </a></li>
        <?php endforeach; ?>
      </ul>
    </div>
  <?php endforeach; ?>
  </div>
  <div class="sidebar-foot">
    <span class="nav-version">v<?php echo htmlspecialchars(APP_VERSION); ?></span>
  </div>
</nav>
<div class="sidebar-backdrop" id="sidebar-backdrop" hidden></div>

<!-- ========== Main content ========== -->
<main class="app-content" id="main-content" tabindex="-1">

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
                   . '<i class="fas fa-key me-2" aria-hidden="true"></i><strong>' . htmlspecialchars($opnmgr_crypto_title, ENT_QUOTES) . '</strong> '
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
<!-- Not signed in: no shell -->
<main class="app-content-full" id="main-content" tabindex="-1">
<?php endif; ?>

<script nonce="<?= htmlspecialchars(csp_nonce()) ?>">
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

  var status = document.getElementById('globalSearchStatus');
  function hide() { panel.classList.add('d-none'); panel.innerHTML = ''; }

  function render(data) {
    var html = '';
    if (data.customers && data.customers.length) {
      html += '<div class="sr-group">Customers</div>';
      data.customers.forEach(function (c) {
        html += '<a href="' + esc(c.url) + '"><span><i class="fas fa-building me-2" aria-hidden="true"></i>' +
                esc(c.name) + '</span><span class="sr-meta">' + c.count + ' firewalls</span></a>';
      });
    }
    if (data.sites && data.sites.length) {
      html += '<div class="sr-group">Sites</div>';
      data.sites.forEach(function (s) {
        html += '<a href="' + esc(s.url) + '"><span><i class="fas fa-location-dot me-2" aria-hidden="true"></i>' +
                esc(s.customer) + ' / ' + esc(s.name) + '</span><span class="sr-meta">' +
                s.count + ' firewalls</span></a>';
      });
    }
    if (data.firewalls && data.firewalls.length) {
      html += '<div class="sr-group">Firewalls' +
              (data.total > data.firewalls.length ? ' (' + data.firewalls.length + ' of ' + data.total + ')' : '') +
              '</div>';
      data.firewalls.forEach(function (f) {
        var tone = f.status === 'online' ? 'success' : 'danger';
        var where = [f.customer, f.site].filter(Boolean).join(' / ');
        html += '<a href="' + esc(f.url) + '"><span><span class="status-dot status-dot-' + tone + '" aria-hidden="true"></span><span class="visually-hidden">' + esc(f.status) + ': </span>' +
                esc(f.hostname) + (where ? ' <span class="sr-meta">' + esc(where) + '</span>' : '') +
                '</span><span class="sr-meta">' + esc(f.wan_ip || '') + '</span></a>';
      });
    }
    if (!html) {
      html = '<div class="sr-group">No matches</div>';
    } else if (data.total > (data.firewalls || []).length) {
      html += '<a href="/search.php?q=' + encodeURIComponent(input.value) +
              '"><span><i class="fas fa-arrow-right me-2" aria-hidden="true"></i>See all ' + data.total + ' results</span></a>';
    }
    panel.innerHTML = html;
    panel.classList.remove('d-none');
    // Announced to screen readers: the panel appears without moving focus.
    if (status) {
      var n = (data.customers || []).length + (data.sites || []).length + (data.total || 0);
      status.textContent = n ? n + ' search results. Press Tab to reach them.' : 'No matches';
    }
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
