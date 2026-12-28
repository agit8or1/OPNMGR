<?php
/**
 * Customer portal page shell (msp.tenant_logins): the MSPZero tokens and components, the strict script policy
 * (inc/csp.php: no inline script without the nonce, no inline handlers), and a navigation of the portal pages only.
 * Staff navigation, search, incidents and the dashboard are never rendered here.
 */
require_once __DIR__ . '/../csp.php';

/** Portal navigation: path => [label, icon]. */
const PORTAL_NAV = [
    'portal/index.php'   => ['Overview', 'gauge-high'],
    'portal/alerts.php'  => ['Alerts', 'bell'],
    'portal/reports.php' => ['Reports', 'file-lines'],
    'portal/account.php' => ['Account', 'user-gear'],
];

if (!function_exists('portal_e')) {
    function portal_e($v): string
    {
        return htmlspecialchars((string)$v, ENT_QUOTES, 'UTF-8');
    }
}

if (!function_exists('portal_query_id')) {
    /** A positive integer id from the query string, or 0. */
    function portal_query_id(string $name = 'id'): int
    {
        $v = filter_input(INPUT_GET, $name, FILTER_VALIDATE_INT, ['options' => ['min_range' => 1]]);
        if ($v === null && isset($_GET[$name])) {   // the CLI test runner fills $_GET directly
            $v = filter_var($_GET[$name], FILTER_VALIDATE_INT, ['options' => ['min_range' => 1]]);
        }
        return is_int($v) ? $v : 0;
    }
}

if (!function_exists('portal_brand')) {
    /** @return array{name:string, logo:string} */
    function portal_brand(): array
    {
        $name = 'OPNManager';
        $logo = '';
        try {
            require_once __DIR__ . '/../branding.php';
            $s = db()->prepare('SELECT `name`,`value` FROM settings WHERE `name` IN (?, ?, ?)');
            $s->execute(['brand_name', 'logo', BRANDING_LOGO_SETTING]);
            $map = $s->fetchAll(PDO::FETCH_KEY_PAIR) ?: [];
            if (!empty($map['brand_name'])) {
                $name = (string)$map['brand_name'];
            }
            $logo = (string)branding_logo_url($map);
        } catch (Throwable $e) {
            // the defaults
        }
        return ['name' => $name, 'logo' => $logo];
    }
}

if (!function_exists('portal_start')) {
    /**
     * Send the headers and open the page.
     *
     * @param array{customer_id:int, customer_name:string} $account
     */
    function portal_start(string $title, string $active, array $account): void
    {
        header('X-Content-Type-Options: nosniff');
        header('X-Frame-Options: DENY');
        header('Referrer-Policy: same-origin');
        header('Cache-Control: private, no-store');
        csp_send_strict();
        $brand = portal_brand();
        $user = (string)($_SESSION['username'] ?? '');
        ?>
<!doctype html>
<html lang="en" data-theme="dark" data-bs-theme="dark" data-cs-theme="system" data-density="compact">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width,initial-scale=1">
  <title><?= portal_e($title) ?> - <?= portal_e($brand['name']) ?></title>
  <?php require __DIR__ . '/../head_assets.php'; ?>
  <link rel="stylesheet" href="/assets/css/pages/portal.css?v=<?= rawurlencode(defined('APP_VERSION') ? APP_VERSION : '1') ?>">
</head>
<body class="portal">
<a class="skip-link" href="#main-content">Skip to content</a>
<header class="portal-header">
  <div class="portal-brand">
    <?php if ($brand['logo'] !== ''): ?><img src="<?= portal_e($brand['logo']) ?>" alt="" class="portal-logo"><?php else: ?><span class="portal-brand-icon" aria-hidden="true"><i class="fas fa-shield-halved"></i></span><?php endif; ?>
    <span class="portal-brand-name"><?= portal_e($brand['name']) ?></span>
    <span class="portal-customer"><?= portal_e($account['customer_name']) ?></span>
  </div>
  <nav class="portal-nav" aria-label="Customer portal">
    <?php foreach (PORTAL_NAV as $path => [$label, $icon]): ?>
      <a href="/<?= portal_e($path) ?>"<?= $path === $active ? ' class="active" aria-current="page"' : '' ?>><i class="fas fa-<?= portal_e($icon) ?> fa-fw" aria-hidden="true"></i><?= portal_e($label) ?></a>
    <?php endforeach; ?>
    <a href="/logout.php"><i class="fas fa-right-from-bracket fa-fw" aria-hidden="true"></i>Sign out<span class="visually-hidden"> <?= portal_e($user) ?></span></a>
  </nav>
</header>
<main id="main-content" class="portal-main">
  <div class="page-header"><h1><?= portal_e($title) ?></h1></div>
        <?php
    }
}

if (!function_exists('portal_end')) {
    function portal_end(): void
    {
        ?>
  <p class="portal-footnote">Read-only view of your managed firewalls. For changes, contact your service provider.</p>
</main>
<script src="/assets/vendor/bootstrap-5.3.8/js/bootstrap.bundle.min.js"></script>
</body>
</html>
        <?php
    }
}

if (!function_exists('portal_live_badge')) {
    function portal_live_badge(string $live): string
    {
        $tone = ['online' => 'success', 'stale' => 'warning', 'offline' => 'danger'][$live] ?? 'neutral';
        return '<span class="status-badge tone-' . $tone . '">' . portal_e(ucfirst($live)) . '</span>';
    }
}

if (!function_exists('portal_severity_badge')) {
    function portal_severity_badge(string $severity): string
    {
        $tone = ['critical' => 'danger', 'warning' => 'warning', 'info' => 'info'][$severity] ?? 'neutral';
        return '<span class="status-badge tone-' . $tone . '">' . portal_e(ucfirst($severity)) . '</span>';
    }
}

if (!function_exists('portal_update_text')) {
    /** The update state of a firewall row, in words. */
    function portal_update_text(array $f): string
    {
        if ($f['updates_available']) {
            return 'Update available' . (!empty($f['available_version']) ? ' (' . $f['available_version'] . ')' : '')
                . ($f['reboot_required'] ? '; reboot pending' : '');
        }
        if ($f['reboot_required']) {
            return 'Reboot pending';
        }
        return empty($f['last_update_check']) ? 'Not checked yet' : 'Up to date';
    }
}

if (!function_exists('portal_when')) {
    function portal_when(?string $ts): string
    {
        return $ts ? date('M j, Y H:i', (int)strtotime($ts)) : 'Never';
    }
}

if (!function_exists('portal_alerts_table')) {
    /** @param array<int, array<string,mixed>> $alerts */
    function portal_alerts_table(array $alerts, bool $withFirewall = true): void
    {
        if (!$alerts) {
            echo '<p class="text-muted mb-0">No open alerts.</p>';
            return;
        }
        ?>
<div class="table-responsive"><table class="table table-sm align-middle mb-0">
  <thead><tr><th scope="col">Severity</th><th scope="col">Alert</th><?php if ($withFirewall): ?><th scope="col">Firewall</th><?php endif; ?><th scope="col">State</th><th scope="col">Since</th><th scope="col">Last seen</th></tr></thead>
  <tbody>
  <?php foreach ($alerts as $a): ?>
    <tr>
      <td><?= portal_severity_badge((string)$a['severity']) ?></td>
      <td><?= portal_e($a['title']) ?></td>
      <?php if ($withFirewall): ?><td><?= $a['firewall_id'] ? '<a href="/portal/firewall.php?id=' . (int)$a['firewall_id'] . '">' . portal_e($a['hostname']) . '</a>' : '&mdash;' ?></td><?php endif; ?>
      <td><?= $a['status'] === 'acknowledged' ? 'Being handled' : 'Open' ?></td>
      <td><?= portal_e(portal_when($a['first_seen_at'])) ?></td>
      <td><?= portal_e(portal_when($a['last_seen_at'])) ?></td>
    </tr>
  <?php endforeach; ?>
  </tbody>
</table></div>
        <?php
    }
}
