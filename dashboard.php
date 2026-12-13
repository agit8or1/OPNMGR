<?php
/**
 * Dashboard (3.92.0, MSPZero design system).
 *
 * Order of importance: what needs attention now (open incidents, offline firewalls, gateway and VPN outages,
 * failing backups, drift), then fleet health and connectivity, then security, then recent activity. Every number
 * comes from this installation's data and every query is limited to the customers the user may see; anything
 * OPNManager does not measure is labelled as such, never shown as zero.
 */
require_once __DIR__ . '/inc/firewall_policy.php';
require_once __DIR__ . '/inc/agent_rollout.php';
require_once __DIR__ . '/inc/bootstrap.php';
require_once __DIR__ . '/inc/firewall_health.php';
require_once __DIR__ . '/inc/alerting.php';
require_once __DIR__ . '/inc/maintenance.php';
require_once __DIR__ . '/inc/health.php';
requireLogin();
$page_title = 'Dashboard';
require_once 'inc/header.php';

[$scopeW, $scopeP] = scope_sql('f.customer_id');
/** COUNT(*) of a query joined to firewalls f, limited to the user's customers. */
$dashCount = function (string $sql, array $params = []) use ($scopeW, $scopeP): int {
    try {
        $s = db()->prepare(str_replace('{scope}', $scopeW, $sql));
        $s->execute(array_merge($params, $scopeP));
        return (int)$s->fetchColumn();
    } catch (Throwable $e) {
        return 0;
    }
};

// --- fleet -----------------------------------------------------------------------------------------------------
$firewalls = [];
$total_firewalls = $online_firewalls = $stale_firewalls = $offline_firewalls = $need_updates = 0;
$avg_health = 0;
try {
    $stmt = db()->prepare("
        SELECT f.id, f.hostname, f.wan_ip, f.wan_interface_stats, f.lan_ip, f.status, f.version,
               f.uptime, f.updates_available, f.last_checkin, f.agent_version,
               f.reboot_required, f.current_version, f.available_version,
               f.customer_name, s.name AS site_name,
               fa.last_checkin AS agent_last_checkin,
               r.overall_grade AS scan_grade, r.security_score AS scan_score, r.risk_level AS scan_risk,
               r.created_at AS scan_at, r.id AS scan_report_id
        FROM firewalls f
        LEFT JOIN sites s ON s.id = f.site_id
        LEFT JOIN firewall_agents fa ON f.id = fa.firewall_id AND fa.agent_type = 'primary'
        -- The most recent configuration scan per firewall: health says whether the box is up, not whether its
        -- configuration is safe.
        LEFT JOIN (
            SELECT s1.firewall_id, s1.id, s1.overall_grade, s1.security_score, s1.risk_level, s1.created_at
            FROM ai_scan_reports s1
            JOIN (SELECT firewall_id, MAX(id) AS id FROM ai_scan_reports GROUP BY firewall_id) s2 ON s2.id = s1.id
        ) r ON r.firewall_id = f.id
        WHERE {$scopeW}
        ORDER BY f.hostname ASC
    ");
    $stmt->execute($scopeP);
    $firewalls = $stmt->fetchAll(PDO::FETCH_ASSOC);

    $latest_major_version = '';
    foreach ($firewalls as $fwv) {
        if (!empty($fwv['current_version']) && $fwv['current_version'] !== 'Unknown'
            && version_compare($fwv['current_version'], $latest_major_version, '>')) {
            $latest_major_version = $fwv['current_version'];
        }
    }
    $total_firewalls = count($firewalls);
    $health_sum = 0;
    foreach ($firewalls as &$fw) {
        $fw['health_report'] = calculateHealthReport($fw, $latest_major_version);
        $fw['health_score'] = $fw['health_report']['score'];
        $fw['health_grade'] = $fw['health_report']['grade'];
        $health_sum += $fw['health_score'];
        $fw['live_status'] = 'offline';
        $seen = $fw['agent_last_checkin'] ?: ($fw['status'] === 'online' ? $fw['last_checkin'] : null);
        if (!empty($seen)) {
            $mins = (time() - strtotime($seen)) / 60;
            if ($mins <= 5) {
                $fw['live_status'] = 'online';
            } elseif ($mins <= 1440) {
                $fw['live_status'] = 'stale';
            }
        }
        $online_firewalls += $fw['live_status'] === 'online' ? 1 : 0;
        $stale_firewalls += $fw['live_status'] === 'stale' ? 1 : 0;
        $need_updates += $fw['updates_available'] ? 1 : 0;
    }
    unset($fw);
    $offline_firewalls = $total_firewalls - $online_firewalls - $stale_firewalls;
    $avg_health = $total_firewalls > 0 ? (int)round($health_sum / $total_firewalls) : 0;
} catch (Exception $e) {
    error_log('Dashboard error: ' . $e->getMessage());
}

// --- operations (scoped) ------------------------------------------------------------------------------------------
$incident_counts = alert_incident_counts();   // scope-aware
$t = health_thresholds();
$gateways_down = $dashCount("SELECT COUNT(*) FROM firewall_gateways g JOIN firewalls f ON f.id = g.firewall_id
                             WHERE LOWER(g.status) IN ('down','force_down') AND {scope}");
// Only monitored tunnels count (3.101.4): site-to-site by default, clients only when switched on (inc/vpn/alerts.php).
require_once __DIR__ . '/inc/vpn/alerts.php';
$vpn_down = array_sum(vpn_monitored_down(array_map(fn($f) => (int)$f['id'], $firewalls)));
$certs_due = $dashCount("SELECT COUNT(*) FROM firewall_certificates c JOIN firewalls f ON f.id = c.firewall_id
                         WHERE c.days_remaining IS NOT NULL AND c.days_remaining <= ? AND " . health_cert_in_use_sql('c') . " AND {scope}", [$t['cert_medium']]);
$reboot_required = $dashCount('SELECT COUNT(*) FROM firewalls f WHERE f.reboot_required = 1 AND {scope}');
$drift_count = $dashCount("SELECT COUNT(*) FROM config_drift d JOIN firewalls f ON f.id = d.firewall_id
                           WHERE d.status = 'drifted' AND d.acknowledged_at IS NULL AND {scope}");
$backup_failures = $dashCount("SELECT COUNT(*) FROM firewalls f WHERE f.last_backup_status = 'failed' AND {scope}");
$visible_ids = array_map(fn($f) => (int)$f['id'], $firewalls);
$in_maintenance = count(array_intersect(maintenance_firewalls_in_window(), $visible_ids));

// --- what needs attention, most severe first ------------------------------------------------------------------------
$attention = [];
try {
    [$aw, $ap] = alert_scope_sql();
    $s = db()->prepare("SELECT i.id, i.severity, i.status, i.title, i.first_seen_at, f.hostname
                        FROM alert_incidents i LEFT JOIN firewalls f ON f.id = i.firewall_id
                        WHERE i.status IN ('open','acknowledged') AND {$aw}
                        ORDER BY FIELD(i.severity, 'critical', 'warning', 'info'), i.status = 'acknowledged', i.first_seen_at DESC
                        LIMIT 6");
    $s->execute($ap);
    foreach ($s->fetchAll(PDO::FETCH_ASSOC) as $i) {
        $attention[] = [
            'tone' => ['critical' => 'danger', 'warning' => 'warning'][$i['severity']] ?? 'info',
            'label' => ucfirst($i['severity']) . ($i['status'] === 'acknowledged' ? ', acknowledged' : ''),
            'text' => $i['title'], 'where' => $i['hostname'] ?: '', 'when' => $i['first_seen_at'], 'href' => '/incidents.php?id=' . (int)$i['id'],
        ];
    }
} catch (Throwable $e) {
}
foreach ($firewalls as $fw) {
    if ($fw['live_status'] === 'offline' && count($attention) < 10) {
        $attention[] = ['tone' => 'danger', 'label' => 'Offline', 'text' => 'Not checking in', 'where' => $fw['hostname'],
                        'when' => $fw['agent_last_checkin'] ?: $fw['last_checkin'], 'href' => '/firewall_details.php?id=' . (int)$fw['id']];
    }
}
foreach ([[$gateways_down, 'danger', 'Gateway down', 'gateway(s) down', '/firewall_health.php'],
          [$vpn_down, 'danger', 'VPN down', 'VPN tunnel(s) not up', '/firewall_health.php'],
          [$backup_failures, 'warning', 'Backup', 'firewall(s) with a failed last backup', '/firewalls.php'],
          [$drift_count, 'warning', 'Drift', 'unacknowledged configuration change(s)', '/config_drift.php'],
          [$certs_due, 'warning', 'Certificates', 'certificate(s) expired or expiring soon', '/firewall_health.php']] as [$n, $tone, $label, $text, $href]) {
    if ($n > 0) {
        $attention[] = ['tone' => $tone, 'label' => $label, 'text' => "{$n} {$text}", 'where' => '', 'when' => null, 'href' => $href];
    }
}

// --- security --------------------------------------------------------------------------------------------------------
$grades = ['good' => 0, 'warn' => 0, 'bad' => 0, 'none' => 0, 'stale' => 0];
foreach ($firewalls as $fw) {
    if (empty($fw['scan_grade'])) {
        $grades['none']++;
        continue;
    }
    $g = strtoupper($fw['scan_grade'])[0];
    $grades[in_array($g, ['A', 'B'], true) ? 'good' : ($g === 'C' ? 'warn' : 'bad')]++;
    if ((time() - strtotime($fw['scan_at'])) / 86400 > 30) {
        $grades['stale']++;
    }
}
$sec = ['feeds' => null, 'feeds_attention' => 0, 'protected' => null];
if (can('security.view')) {
    try {
        require_once __DIR__ . '/inc/policy/policy.php';
        require_once __DIR__ . '/inc/security/reputation.php';
        $sec['feeds'] = (int)db()->query('SELECT COUNT(*) FROM security_feed_providers WHERE enabled = 1 AND data_types NOT LIKE "%geo%"')->fetchColumn();
        $sec['feeds_attention'] = (int)db()->query('SELECT COUNT(*) FROM security_feed_providers WHERE enabled = 1 AND (consecutive_failures > 0
            OR id IN (SELECT provider_id FROM security_feed_versions WHERE status = "held"))')->fetchColumn();
        $prot = [];
        foreach (security_rep_deployments() as $d) {
            if (in_array($d['firewall_id'], $visible_ids, true) && ($d['component']['mode'] ?? 'block') !== 'monitor'
                && $d['fetched_at'] && strtotime($d['fetched_at']) > time() - (2 * (int)($d['component']['update_hours'] ?? 6) * 3600 + 3600)) {
                $prot[$d['firewall_id']] = true;
            }
        }
        $sec['protected'] = count($prot);
    } catch (Throwable $e) {
    }
}

// --- recent activity ---------------------------------------------------------------------------------------------------
$activity = [];
if (can('audit.view')) {
    try {
        $s = db()->prepare("SELECT a.occurred_at, a.username, a.action, a.message, a.success
                            FROM audit_log a LEFT JOIN firewalls f ON f.id = a.firewall_id
                            WHERE a.actor_type = 'user' AND a.action NOT LIKE 'auth.%' AND a.action NOT LIKE 'authz.%'
                              AND (a.firewall_id IS NULL OR {$scopeW})
                            ORDER BY a.id DESC LIMIT 8");
        $s->execute($scopeP);
        $activity = $s->fetchAll(PDO::FETCH_ASSOC);
    } catch (Throwable $e) {
    }
}

$agentRollout = agent_rollout_state();
$ago = fn($ts) => $ts ? timeAgo($ts) : '';
$statusWord = ['online' => ['success', 'Online'], 'stale' => ['warning', 'Stale'], 'offline' => ['danger', 'Offline']];
?>
<div class="dash-shell" id="dashShell">
<div class="dash-head">
  <h1 class="mb-0">Dashboard</h1>
  <span class="small text-muted"><?= (int)$total_firewalls ?> firewall<?= $total_firewalls === 1 ? '' : 's' ?> in your view · updated <?= htmlspecialchars(date('H:i')) ?></span>
  <div class="ms-auto d-flex gap-2 align-items-center">
    <?php if (can('security.emergency_block')): ?><a class="btn btn-sm btn-outline-danger" href="/security_emergency.php"><i class="fas fa-ban" aria-hidden="true"></i> Emergency block</a><?php endif; ?>
    <label class="visually-hidden" for="autoRefreshSelect">Automatic refresh</label>
    <select id="autoRefreshSelect" class="form-select form-select-sm w-auto" onchange="setAutoRefresh()">
      <option value="0">No automatic refresh</option>
      <option value="60">Refresh every minute</option>
      <option value="120">Refresh every 2 minutes</option>
      <option value="300">Refresh every 5 minutes</option>
      <option value="600">Refresh every 10 minutes</option>
    </select>
  </div>
</div>

<div class="row row-cols-2 row-cols-md-3 row-cols-xl-6 g-2 dash-kpis">
      <?php
      $kpi = function (string $label, string $value, string $meta, string $tone, ?string $href) {
          $tag = $href ? 'a' : 'div';
          echo '<div class="col"><' . $tag . ($href ? ' href="' . htmlspecialchars($href) . '"' : '') . ' class="kpi-tile dash-kpi d-block text-reset text-decoration-none' . ($tone ? ' tone-' . $tone : '') . '">'
             . '<div class="kpi-label">' . htmlspecialchars($label) . '</div><div class="kpi-value">' . htmlspecialchars($value) . '</div>'
             . '<div class="kpi-meta">' . htmlspecialchars($meta) . '</div></' . $tag . '></div>';
      };
      $kpi('Firewalls online', "{$online_firewalls} / {$total_firewalls}", $offline_firewalls ? "{$offline_firewalls} offline" . ($stale_firewalls ? ", {$stale_firewalls} stale" : '') : ($stale_firewalls ? "{$stale_firewalls} stale" : 'All checking in'),
           $offline_firewalls ? 'danger' : ($stale_firewalls ? 'warning' : 'success'), '/firewalls.php');
      $kpi('Open incidents', (string)$incident_counts['total_open'], "{$incident_counts['critical']} critical, {$incident_counts['acknowledged']} acknowledged",
           $incident_counts['critical'] ? 'danger' : ($incident_counts['total_open'] ? 'warning' : ''), can('alert.view') ? '/incidents.php' : null);
      $kpi('Fleet health', $total_firewalls ? "{$avg_health}%" : 'No firewalls', 'Average health score', $total_firewalls ? ($avg_health >= 80 ? 'success' : ($avg_health >= 50 ? 'warning' : 'danger')) : '', can('health.view') ? '/firewall_health.php' : null);
      $kpi('Gateways, VPNs down', (string)($gateways_down + $vpn_down), "{$gateways_down} gateway, {$vpn_down} VPN", ($gateways_down + $vpn_down) ? 'danger' : '', can('health.view') ? '/firewall_health.php' : null);
      $kpi('Updates available', (string)$need_updates, $reboot_required ? "{$reboot_required} need a reboot" : 'Firmware and packages', $need_updates ? 'warning' : '', '/fleet_updates.php');
      $kpi('Drift and backups', (string)($drift_count + $backup_failures), "{$drift_count} drift, {$backup_failures} failed backup" . ($backup_failures === 1 ? '' : 's'), ($drift_count + $backup_failures) ? 'warning' : '', can('drift.view') ? '/config_drift.php' : null);
      ?>
</div>

<div class="dash-grid">
  <section class="card dash-panel dash-lists" aria-label="Attention, firewalls and activity">
    <div class="card-header pb-0">
      <ul class="nav nav-tabs card-header-tabs" role="tablist">
        <li class="nav-item" role="presentation"><button class="nav-link active" id="dash-attention" data-bs-toggle="tab" data-bs-target="#dashTabAttention" type="button" role="tab" aria-controls="dashTabAttention" aria-selected="true">Needs attention<?= $attention ? ' <span class="badge rounded-pill text-bg-secondary">' . count($attention) . '</span>' : '' ?></button></li>
        <li class="nav-item" role="presentation"><button class="nav-link" id="dash-fleet" data-bs-toggle="tab" data-bs-target="#dashTabFleet" type="button" role="tab" aria-controls="dashTabFleet" aria-selected="false">Firewalls <span class="small text-muted"><?= (int)$total_firewalls ?></span></button></li>
        <?php if ($activity): ?><li class="nav-item" role="presentation"><button class="nav-link" id="dash-activity" data-bs-toggle="tab" data-bs-target="#dashTabActivity" type="button" role="tab" aria-controls="dashTabActivity" aria-selected="false">Recent activity</button></li><?php endif; ?>
      </ul>
    </div>
    <div class="tab-content dash-tabs">
      <div class="tab-pane fade show active dash-scroll" id="dashTabAttention" role="tabpanel" aria-labelledby="dash-attention" tabindex="0">
        <?php if (can('alert.view')): ?><div class="dash-tab-link"><a class="small" href="/incidents.php">All incidents</a></div><?php endif; ?>
      <?php if (!$attention): ?>
        <div class="empty-state"><div class="empty-icon"><i class="fas fa-circle-check" aria-hidden="true"></i></div>
          <div class="empty-title">Nothing needs attention</div><div>No open incidents, outages, failed backups or unacknowledged drift in your view.</div></div>
      <?php else: ?>
      <ul class="list-group list-group-flush dash-attention">
        <?php foreach (array_slice($attention, 0, 10) as $a): ?>
        <li class="list-group-item d-flex gap-2 align-items-start">
          <span class="status-badge tone-<?= $a['tone'] ?>"><?= htmlspecialchars($a['label']) ?></span>
          <a class="flex-grow-1 text-reset text-decoration-none" href="<?= htmlspecialchars($a['href']) ?>">
            <span class="d-block"><?= htmlspecialchars($a['text']) ?></span>
            <?php if ($a['where'] !== '' || $a['when']): ?><span class="small text-muted"><?= htmlspecialchars($a['where']) ?><?= $a['where'] !== '' && $a['when'] ? ' · ' : '' ?><?= $a['when'] ? htmlspecialchars(strip_tags($ago($a['when']))) : '' ?></span><?php endif; ?>
          </a>
        </li>
        <?php endforeach; ?>
      </ul>
      <?php endif; ?>
      </div>
      <div class="tab-pane fade dash-pane-flex" id="dashTabFleet" role="tabpanel" aria-labelledby="dash-fleet" tabindex="0">
        <div class="dash-tab-link"><a class="small" href="/firewalls.php">Firewall list</a></div>
      <?php if (!$firewalls): ?>
        <div class="empty-state"><div class="empty-icon"><i class="fas fa-network-wired" aria-hidden="true"></i></div>
          <div class="empty-title">No firewalls yet</div><div><a href="/add_firewall_page.php">Add your first firewall</a> to start monitoring it.</div></div>
      <?php else:
        // Large fleets (3.94.0): the KPIs count every firewall, but the table shows the 50 most in need of attention
        // (offline, then stale, then lowest health), so the page does not grow with the fleet. Up to 50 it is the
        // whole fleet in name order, as before.
        $dashRows = $firewalls;
        $dashLimit = 50;
        if (count($dashRows) > $dashLimit) {
            $rank = ['offline' => 0, 'stale' => 1];
            usort($dashRows, fn($a, $b) => [$rank[$a['live_status']] ?? 2, (int)$a['health_score'], $a['hostname']]
                                          <=> [$rank[$b['live_status']] ?? 2, (int)$b['health_score'], $b['hostname']]);
            $dashRows = array_slice($dashRows, 0, $dashLimit);
        }
      ?>
      <div class="table-responsive dash-fw-wrap dash-scroll" role="region" aria-label="Firewalls" tabindex="0">
        <table class="table mb-0 dash-fw-table">
          <thead><tr><th scope="col">Firewall</th><th scope="col">Status</th><th scope="col">Customer / site</th><th scope="col">Health</th>
            <th scope="col" title="Grade from the most recent configuration scan. Health and this measure different things.">Scan</th><th scope="col">Last check-in</th><th scope="col">Agent</th><th scope="col"><span class="visually-hidden">Flags</span></th></tr></thead>
          <tbody>
          <?php foreach ($dashRows as $fw):
            [$tone, $word] = $statusWord[$fw['live_status']];
            $health = (int)$fw['health_score'];
            $hTone = $health >= 80 ? 'success' : ($health >= 50 ? 'warning' : 'danger');
            $hTip = function_exists('buildHealthTooltip') && !empty($fw['health_report']) ? buildHealthTooltip($fw['health_report']) : '';
            $agentNow = $fw['agent_version'] ?: '';
          ?>
            <tr>
              <td><a class="fw-semibold font-monospace" href="/firewall_details.php?id=<?= (int)$fw['id'] ?>"><?= htmlspecialchars($fw['hostname'] ?: 'Unnamed') ?></a>
                <div class="small text-muted font-monospace"><?= htmlspecialchars(firewall_wan_address($fw) ?: '-') ?></div></td>
              <td><span class="status-badge tone-<?= $tone ?>"><?= $word ?></span></td>
              <td><?= $fw['customer_name'] ? htmlspecialchars($fw['customer_name']) . ($fw['site_name'] ? ' <span class="text-muted">/ ' . htmlspecialchars($fw['site_name']) . '</span>' : '') : '<span class="text-muted">Unassigned</span>' ?></td>
              <td class="dash-health-cell"><a class="dash-health text-reset text-decoration-none" href="/firewall_health.php?firewall=<?= (int)$fw['id'] ?>" title="<?= htmlspecialchars($hTip) ?>">
                  <span class="dash-meter" aria-hidden="true"><span class="dash-meter-fill tone-<?= $hTone ?>" style="width:<?= $health ?>%"></span></span>
                  <span class="tabular"><?= $health ?>%</span><?php if (!empty($fw['health_grade'])): ?> <span class="health-grade-label small tone-<?= $hTone ?>"><?= htmlspecialchars($fw['health_grade']) ?></span><?php endif; ?></a></td>
              <td><?php if (!empty($fw['scan_grade'])):
                    $gr = strtoupper($fw['scan_grade']);
                    // A and B good, C a warning, D and F bad. A grade older than 30 days describes a configuration that
                    // may no longer exist: it is shown as old, in a neutral tone, rather than as current.
                    $gTone = in_array($gr[0], ['A', 'B'], true) ? 'success' : ($gr[0] === 'C' ? 'warning' : 'danger');
                    $staleScan = (time() - strtotime($fw['scan_at'])) / 86400 > 30; ?>
                  <a class="status-badge tone-<?= $staleScan ? 'neutral' : $gTone ?> text-decoration-none" href="/ai_reports.php?report_id=<?= (int)$fw['scan_report_id'] ?>"
                     title="<?= htmlspecialchars('Security score ' . (int)$fw['scan_score'] . ', risk ' . $fw['scan_risk'] . ', scanned ' . date('Y-m-d', strtotime($fw['scan_at']))) ?>"><?= htmlspecialchars($gr) ?><?= $staleScan ? ' (old)' : '' ?></a>
                  <?php else: ?><span class="text-muted small" title="This firewall has never been scanned">Not scanned</span><?php endif; ?></td>
              <td class="small"><?= $ago($fw['agent_last_checkin'] ?: $fw['last_checkin']) ?: '<span class="text-muted">Never</span>' ?></td>
              <?php $agentNew = ($agentNow !== '' && $agentNow !== AGENT_VERSION); ?>
              <td class="small">v<?= htmlspecialchars($agentNow ?: '?') ?><?php if ($agentNew): ?>
                  <a href="/settings.php#agent_auto_promote" class="agent-upgrade" title="<?= htmlspecialchars('v' . AGENT_VERSION . ' is published; rollout stage is ' . $agentRollout['stage']) ?>">&rarr; <?= htmlspecialchars(AGENT_VERSION) ?><?php if ($agentRollout['stage'] === 'held'): ?> <span class="agent-held">held</span><?php endif; ?></a><?php endif; ?></td>
              <td class="text-nowrap"><?php if ($fw['reboot_required']): ?><span class="status-badge tone-warning">Reboot</span> <?php endif; ?><?php if ($fw['updates_available']): ?><span class="status-badge tone-info">Update</span><?php endif; ?></td>
            </tr>
          <?php endforeach; ?>
          </tbody>
        </table>
      </div>
      <?php if (count($dashRows) < $total_firewalls): ?>
      <div class="card-footer small text-muted">Showing the <?= count($dashRows) ?> firewalls most in need of attention, of <?= (int)$total_firewalls ?>.
        <a href="/firewalls.php">See every firewall</a></div>
      <?php endif; ?>
      <?php endif; ?>
      </div>
      <?php if ($activity): ?>
      <div class="tab-pane fade dash-scroll" id="dashTabActivity" role="tabpanel" aria-labelledby="dash-activity" tabindex="0">
        <div class="dash-tab-link"><a class="small" href="/audit_log.php">Audit log</a></div>
      <ul class="list-group list-group-flush">
        <?php foreach ($activity as $a): ?>
        <li class="list-group-item small">
          <div class="d-flex gap-2"><span class="fw-medium"><?= htmlspecialchars((string)$a['username']) ?></span><span class="text-muted ms-auto"><?= htmlspecialchars(strip_tags($ago($a['occurred_at']))) ?></span></div>
          <div class="text-truncate" title="<?= htmlspecialchars((string)$a['message']) ?>"><?= (int)$a['success'] ? '' : '<span class="status-badge tone-danger">Failed</span> ' ?><?= htmlspecialchars((string)($a['message'] ?: $a['action'])) ?></div>
        </li>
        <?php endforeach; ?>
      </ul>
      </div>
      <?php endif; ?>
    </div>
  </section>

  <section class="card dash-panel dash-map-card" aria-labelledby="dash-map">
    <div class="card-header d-flex align-items-center"><h2 class="section-title mb-0" id="dash-map">Locations</h2>
      <?php if (isAdmin()): ?><a class="small ms-auto" href="/settings.php#server_location">Management server location</a><?php endif; ?></div>
    <div id="networkMap" class="dash-map" role="region" aria-label="Map of firewall locations"></div>
  </section>

  <div class="dash-side">
    <section class="card dash-panel" aria-labelledby="dash-security">
      <div class="card-header d-flex align-items-center"><h2 class="section-title mb-0" id="dash-security">Security</h2>
        <?php if (can('security.view')): ?><a class="small ms-auto" href="/security_center.php">Security Center</a><?php endif; ?></div>
      <div class="card-body dash-scroll">
        <dl class="dash-facts mb-0">
          <dt>Configuration scans</dt>
          <dd><?php if ($total_firewalls): ?>
            <span class="status-badge tone-success"><?= $grades['good'] ?> A–B</span>
            <span class="status-badge tone-warning"><?= $grades['warn'] ?> C</span>
            <span class="status-badge tone-danger"><?= $grades['bad'] ?> D–F</span>
            <?php if ($grades['none']): ?><span class="status-badge tone-neutral"><?= $grades['none'] ?> not scanned</span><?php endif; ?>
            <?php if ($grades['stale']): ?><div class="small text-muted mt-1"><?= $grades['stale'] ?> scan<?= $grades['stale'] === 1 ? ' is' : 's are' ?> older than 30 days</div><?php endif; ?>
          <?php else: ?><span class="text-muted">No firewalls</span><?php endif; ?></dd>
          <?php if ($sec['protected'] !== null): ?>
          <dt>IP reputation protection</dt>
          <dd><?= (int)$sec['protected'] ?> of <?= (int)$total_firewalls ?> firewalls</dd>
          <dt>Threat feeds</dt>
          <dd><?= (int)$sec['feeds'] ?> enabled<?php if ($sec['feeds_attention']): ?> · <span class="status-badge tone-warning"><?= (int)$sec['feeds_attention'] ?> need attention</span><?php endif; ?></dd>
          <?php endif; ?>
          <dt>Blocked connections</dt>
          <dd class="text-muted">Not measured: agents do not report firewall-log statistics yet</dd>
        </dl>
      </div>
    </section>
    <section class="card dash-status" aria-labelledby="dash-status">
      <div class="card-header"><h2 class="section-title mb-0" id="dash-status">Status</h2></div>
      <div class="card-body">
        <div class="dash-chart"><canvas id="statusChart" role="img" aria-label="<?= htmlspecialchars("{$online_firewalls} online, {$stale_firewalls} stale, {$offline_firewalls} offline") ?>"></canvas></div>
        <ul class="list-inline small mb-0 mt-2 text-center">
          <li class="list-inline-item"><span class="status-dot status-dot-success" aria-hidden="true"></span><?= (int)$online_firewalls ?> online</li>
          <li class="list-inline-item"><span class="status-dot status-dot-warning" aria-hidden="true"></span><?= (int)$stale_firewalls ?> stale</li>
          <li class="list-inline-item"><span class="status-dot status-dot-danger" aria-hidden="true"></span><?= (int)$offline_firewalls ?> offline</li>
          <?php if ($in_maintenance): ?><li class="list-inline-item"><span class="status-dot status-dot-info" aria-hidden="true"></span><?= (int)$in_maintenance ?> in maintenance</li><?php endif; ?>
        </ul>
      </div>
    </section>
  </div>
</div>
</div>

<style>
.dash-attention .list-group-item { padding: 10px 16px; }
.dash-attention .status-badge { flex: 0 0 auto; min-width: 84px; justify-content: center; }
.dash-fw-wrap { max-height: 520px; overflow: auto; }
/* One screen (3.100.2): on desktop the dashboard fills the window and each panel scrolls inside itself. */
.dash-head { display: flex; flex-wrap: wrap; align-items: baseline; gap: 8px 16px; margin-bottom: 12px; }
.dash-head h1 { font-size: 1.5rem; }
.dash-kpis { margin-bottom: 12px; }
.dash-kpi { padding: 8px 12px; }
.dash-kpi .kpi-value { font-size: 1.35rem; }
.dash-kpi .kpi-label, .dash-kpi .kpi-meta { white-space: nowrap; overflow: hidden; text-overflow: ellipsis; }
.dash-grid { display: grid; gap: 12px; grid-template-columns: 1fr; }
.dash-side { display: flex; flex-direction: column; gap: 12px; min-height: 0; }
.dash-tab-link { display: flex; justify-content: flex-end; padding: 6px 16px 0; }
.dash-map { height: 360px; }
@media (min-width: 1200px) {
  .dash-shell { display: flex; flex-direction: column; height: calc(100dvh - var(--dash-offset, 140px)); min-height: 520px; }
  .dash-grid { flex: 1 1 auto; min-height: 0; grid-template-columns: minmax(0, 5fr) minmax(0, 5fr) minmax(0, 3fr); }
  .dash-panel { display: flex; flex-direction: column; min-height: 0; margin: 0; }
  .dash-lists .dash-tabs { flex: 1 1 auto; min-height: 0; display: flex; flex-direction: column; }
  .dash-lists .tab-pane.active { flex: 1 1 auto; min-height: 0; display: flex; flex-direction: column; }
  .dash-scroll { overflow: auto; min-height: 0; }
  .dash-lists .dash-fw-wrap { max-height: none; flex: 1 1 auto; }
  .dash-map-card .dash-map { flex: 1 1 auto; height: auto; min-height: 0; }
  .dash-side > .dash-panel:first-child { flex: 1 1 auto; }
  .dash-side > .dash-status { flex: 0 0 auto; }
}
.dash-fw-table thead th { position: sticky; top: 0; z-index: 2; }
.dash-lists .dash-fw-table { font-size: var(--cs-font-size-sm); }
.dash-lists .dash-fw-table td, .dash-lists .dash-fw-table th { white-space: nowrap; padding: 6px 10px; }
.dash-health-cell { min-width: 120px; white-space: nowrap; }
.dash-health { display: inline-flex; align-items: center; gap: 8px; }
.health-grade-label { font-weight: 600; }
.health-grade-label.tone-success { color: var(--cs-color-status-success-text); }
.health-grade-label.tone-warning { color: var(--cs-color-status-warning-text); }
.health-grade-label.tone-danger { color: var(--cs-color-status-danger-text); }
.dash-meter { display: inline-block; width: 48px; height: 6px; border-radius: var(--cs-radius-pill); background: var(--cs-color-bg-sunken); overflow: hidden; }
.dash-meter-fill { display: block; height: 100%; }
.dash-meter-fill.tone-success { background: var(--cs-color-status-success-graphic); }
.dash-meter-fill.tone-warning { background: var(--cs-color-status-warning-graphic); }
.dash-meter-fill.tone-danger { background: var(--cs-color-status-danger-graphic); }
.dash-facts dt { font-size: var(--cs-font-size-sm); font-weight: 500; color: var(--cs-color-text-muted); margin-top: 10px; }
.dash-facts dt:first-child { margin-top: 0; }
.dash-facts dd { margin: 2px 0 0; display: flex; flex-wrap: wrap; gap: 4px; align-items: center; }
.dash-chart { height: 180px; }
.dash-status .dash-chart { height: 130px; }
.dash-map { border-radius: 0 0 var(--cs-radius-lg) var(--cs-radius-lg); }
.map-marker { width: 18px; height: 18px; border-radius: 50%; border: 2px solid var(--cs-color-bg-surface); box-shadow: var(--cs-shadow-1); }
.map-marker.online { background: var(--cs-color-status-success-graphic); }
.map-marker.offline { background: var(--cs-color-status-danger-graphic); }
.map-marker.stale { background: var(--cs-color-status-warning-graphic); }
.map-marker.server { width: 22px; height: 22px; background: var(--cs-color-action-primary-bg); }
.leaflet-popup-content-wrapper, .leaflet-popup-tip { background: var(--cs-color-bg-raised); color: var(--cs-color-text-primary); }
.leaflet-container a.leaflet-popup-close-button { color: var(--cs-color-text-muted); }
</style>

<link rel="stylesheet" href="/assets/vendor/leaflet-1.9.4/leaflet.css">
<script src="/assets/vendor/leaflet-1.9.4/leaflet.js"></script>
<script src="/assets/vendor/chartjs-4.5.1/chart.umd.min.js"></script>
<script>
document.addEventListener('DOMContentLoaded', function () {
  function tok(n) { return getComputedStyle(document.documentElement).getPropertyValue(n).trim(); }
  function colours() {
    return [tok('--cs-color-status-success-graphic'), tok('--cs-color-status-warning-graphic'), tok('--cs-color-status-danger-graphic')];
  }
  var statusChart = new Chart(document.getElementById('statusChart'), {
    type: 'doughnut',
    data: { labels: ['Online', 'Stale', 'Offline'],
            datasets: [{ data: [<?= (int)$online_firewalls ?>, <?= (int)$stale_firewalls ?>, <?= (int)$offline_firewalls ?>], backgroundColor: colours(),
                         borderColor: tok('--cs-color-bg-surface'), borderWidth: 2 }] },
    options: { responsive: true, maintainAspectRatio: false, cutout: '64%', animation: !window.matchMedia('(prefers-reduced-motion: reduce)').matches,
               plugins: { legend: { display: false } },
               onClick: function (e, el) { if (el.length) { window.location.href = '/firewalls.php?status=' + ['online', 'all', 'offline'][el[0].index]; } } }
  });
  document.addEventListener('themechange', function () {
    statusChart.data.datasets[0].backgroundColor = colours();
    statusChart.data.datasets[0].borderColor = tok('--cs-color-bg-surface');
    statusChart.update();
  });

  // One screen: the shell's height is the window below where the shell starts, less the page's bottom padding.
  var shell = document.getElementById('dashShell');
  function fitShell() {
    var main = shell.parentElement;
    var pad = parseFloat(getComputedStyle(main).paddingBottom) || 0;
    shell.style.setProperty('--dash-offset', Math.ceil(shell.getBoundingClientRect().top + window.scrollY + pad + 1) + 'px');
  }
  fitShell();

  var map = L.map('networkMap', { zoomControl: true }).setView([39.0997, -94.5786], 4);
  window.addEventListener('resize', fitShell);
  document.querySelectorAll('#dashShell [data-bs-toggle="tab"]').forEach(function (b) {
    b.addEventListener('shown.bs.tab', function () { map.invalidateSize(); });
  });
  L.tileLayer('https://{s}.tile.openstreetmap.org/{z}/{x}/{y}.png', { attribution: '&copy; OpenStreetMap contributors', maxZoom: 18 }).addTo(map);
  setTimeout(function () { map.invalidateSize(); }, 300);
  window.addEventListener('resize', function () { map.invalidateSize(); });
  function icon(cls, size) { return L.divIcon({ className: '', html: '<div class="map-marker ' + cls + '"></div>', iconSize: [size, size], iconAnchor: [size / 2, size / 2] }); }
  function esc(s) { return String(s == null ? '' : s).replace(/[&<>"']/g, function (c) { return { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]; }); }
  fetch('/api/get_map_locations.php').then(function (r) { return r.json(); }).then(function (data) {
    if (!data.success) { return; }
    var bounds = [];
    if (data.server) {
      bounds.push([data.server.latitude, data.server.longitude]);
      L.marker([data.server.latitude, data.server.longitude], { icon: icon('server', 22), title: 'Management server' }).addTo(map)
        .bindPopup('<strong>' + esc(data.server.name) + '</strong><br><small>' + esc(data.server.hostname || '') + '</small>');
    }
    (data.firewalls || []).forEach(function (fw) {
      bounds.push([fw.latitude, fw.longitude]);
      L.marker([fw.latitude, fw.longitude], { icon: icon(fw.status === 'online' ? 'online' : 'offline', 18), title: fw.hostname + ' (' + fw.status + ')' }).addTo(map)
        .bindPopup('<strong>' + esc(fw.name) + '</strong><br>' + esc(fw.status) + (fw.city ? '<br><small>' + esc(fw.city) + '</small>' : '') + '<br><a href="/firewall_details.php?id=' + encodeURIComponent(fw.id) + '">Details</a>');
    });
    if (bounds.length > 1) { map.fitBounds(bounds, { padding: [30, 30] }); }
  }).catch(function () {});
});

var autoRefreshInterval = null;
function setAutoRefresh() {
  var s = parseInt(document.getElementById('autoRefreshSelect').value, 10);
  if (autoRefreshInterval) { clearInterval(autoRefreshInterval); autoRefreshInterval = null; }
  try {
    if (s > 0) { autoRefreshInterval = opnmgrEvery(function () { location.reload(); }, s * 1000); localStorage.setItem('dashboardAutoRefresh', s); }
    else { localStorage.removeItem('dashboardAutoRefresh'); }
  } catch (e) {}
}
document.addEventListener('DOMContentLoaded', function () {
  var s = null;
  try { s = localStorage.getItem('dashboardAutoRefresh'); } catch (e) {}
  if (s) { document.getElementById('autoRefreshSelect').value = s; setAutoRefresh(); }
});
</script>

<?php require_once 'inc/footer.php'; ?>
