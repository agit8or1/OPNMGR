<?php
// Force no caching - CRITICAL for debugging
header('Cache-Control: no-store, no-cache, must-revalidate, max-age=0');
header('Cache-Control: post-check=0, pre-check=0', false);
header('Pragma: no-cache');
header('Expires: Thu, 01 Jan 1970 00:00:00 GMT');

require_once __DIR__ . '/inc/bootstrap.php';
require_once __DIR__ . '/inc/security_posture.php';
require_once __DIR__ . '/inc/agent_version.php';
require_once __DIR__ . '/inc/agent_package.php';
require_once __DIR__ . '/inc/agent_install_ui.php';
require_once __DIR__ . '/inc/alert_policy.php';
requireLogin();

$id = (int)($_GET['id'] ?? 0);
require_firewall_scope($id);
if (!$id) {
    header('Location: /firewalls.php');
    exit;
}

try {
    $stmt = db()->prepare('
        SELECT f.*,
               GROUP_CONCAT(t.name SEPARATOR ", ") as tag_names, GROUP_CONCAT(t.color SEPARATOR ", ") as tag_colors
        FROM firewalls f
        LEFT JOIN firewall_tags ft ON f.id = ft.firewall_id
        LEFT JOIN tags t ON ft.tag_id = t.id
        WHERE f.id = ?
        GROUP BY f.id
    ');
    $stmt->execute([$id]);
    $firewall = $stmt->fetch(PDO::FETCH_ASSOC);
    
    // Fetch agent details
    $agent_stmt = db()->prepare('SELECT agent_version, status, last_checkin FROM firewall_agents WHERE firewall_id = ? AND agent_type = ? LIMIT 1');
    $agent_stmt->execute([$id, 'primary']);
    $agent = $agent_stmt->fetch(PDO::FETCH_ASSOC);

    // Add agent data to firewall
    if ($agent) {
        $firewall['agent_version'] = $agent['agent_version'];
        $firewall['agent_status'] = $agent['status'];
        $firewall['agent_last_checkin'] = $agent['last_checkin'];
    }

    // Fetch all unique companies for dropdown
    $companies_stmt = db()->query('SELECT DISTINCT customer_group FROM firewalls WHERE customer_group IS NOT NULL AND customer_group != "" ORDER BY customer_group');
    $all_companies = $companies_stmt->fetchAll(PDO::FETCH_COLUMN);

    // Fetch all tags for dropdown
    $tags_stmt = db()->query('SELECT id, name, color FROM tags ORDER BY name');
    $all_tags = $tags_stmt->fetchAll(PDO::FETCH_ASSOC);

    // Get both agent types separately
    $stmt = db()->prepare('
        SELECT agent_type, agent_version, last_checkin, status,
               TIMESTAMPDIFF(SECOND, last_checkin, NOW()) as seconds_ago, wan_ip, lan_ip
        FROM firewall_agents
        WHERE firewall_id = ?
        ORDER BY agent_type
    ');
    $stmt->execute([$id]);
    $agents = [];
    while ($agent = $stmt->fetch(PDO::FETCH_ASSOC)) {
        $agents[$agent['agent_type']] = $agent;
    }
} catch (Exception $e) {
    $firewall = null;
    $agents = [];
}

// Fetch WAN interface stats
$wan_stats = [];
try {
    $wan_stmt = db()->prepare('SELECT * FROM firewall_wan_interfaces WHERE firewall_id = ? ORDER BY interface_name');
    $wan_stmt->execute([$id]);
    $wan_stats = $wan_stmt->fetchAll(PDO::FETCH_ASSOC);
} catch (Exception $e) {
    // Table might not exist yet
}

if (!$firewall) {
    header('Location: /firewalls.php');
    exit;
}

// Get log analysis statistics for this firewall
$log_analysis_rows = [];
$log_analysis_stats = [
    'total_analyses' => 0,
    'total_threats' => 0,
    'total_blocks' => 0,
    'total_failed_auth' => 0,
    'avg_anomaly_score' => 0
];

try {
    // Counted once per scan, not once per log file.
    //
    // api/ai_scan.php writes one log_analysis_results row per log it read, and
    // fills each with the SAME report-level figures - $analysis['blocked_attempts']
    // is the model's count for the whole scan, written three times when three
    // logs were read. Summing the rows therefore multiplied every total by the
    // number of logs: a scan reporting 5 blocked attempts showed 15, and two
    // such scans showed 30.
    //
    // The inner query collapses each report to one row before the outer one adds
    // them up, which also makes the figure agree with the detail panel below.
    $stats_query = "SELECT
        COUNT(*) as total_analyses,
        SUM(per_report.threats) as total_threats,
        SUM(per_report.blocked) as total_blocks,
        SUM(per_report.failed_auth) as total_failed_auth,
        AVG(per_report.anomaly) as avg_anomaly_score
    FROM (
        SELECT asr.id,
               MAX(lar.active_threats IS NOT NULL AND JSON_LENGTH(lar.active_threats) > 0) AS threats,
               MAX(COALESCE(lar.blocked_attempts, 0))     AS blocked,
               MAX(COALESCE(lar.failed_auth_attempts, 0)) AS failed_auth,
               MAX(COALESCE(lar.anomaly_score, 0))        AS anomaly
          FROM ai_scan_reports asr
          LEFT JOIN log_analysis_results lar ON asr.id = lar.report_id
         WHERE asr.firewall_id = ? AND asr.scan_type = 'config_with_logs'
           AND asr.created_at >= DATE_SUB(NOW(), INTERVAL 30 DAY)
         GROUP BY asr.id
    ) per_report";

    $stats_stmt = db()->prepare($stats_query);
    $stats_stmt->execute([$id]);
    $log_analysis_stats = $stats_stmt->fetch(PDO::FETCH_ASSOC) ?: $log_analysis_stats;
    // The rows the totals are made of. The tiles showed four numbers with no way
    // to ask what was in them - "12 blocked attempts" over thirty days, and no
    // route to which scan, which log, or what was blocked. Fifteen rows on this
    // installation, so they are fetched with the totals rather than behind an
    // endpoint that would have to be built, guarded and kept in step.
    $detail_stmt = db()->prepare(
        "SELECT lar.id, lar.report_id, lar.log_type, lar.lines_analyzed,
                lar.active_threats, lar.suspicious_ips, lar.blocked_attempts,
                lar.failed_auth_attempts, lar.anomaly_score, lar.threat_level,
                asr.created_at, asr.overall_grade
           FROM log_analysis_results lar
           JOIN ai_scan_reports asr ON asr.id = lar.report_id
          WHERE asr.firewall_id = ? AND asr.scan_type = 'config_with_logs'
            AND asr.created_at >= DATE_SUB(NOW(), INTERVAL 30 DAY)
          ORDER BY asr.created_at DESC, lar.log_type"
    );
    $detail_stmt->execute([$id]);
    $log_analysis_rows = $detail_stmt->fetchAll(PDO::FETCH_ASSOC);
} catch (Exception $e) {
    error_log("Error fetching log analysis stats: " . $e->getMessage());
}

// Flatten the JSON columns once, here, rather than in the markup.
$log_threat_items = [];
$log_ip_items = [];
foreach ($log_analysis_rows as $r) {
    foreach (['active_threats' => &$log_threat_items, 'suspicious_ips' => &$log_ip_items] as $col => &$bucket) {
        $decoded = json_decode((string) ($r[$col] ?? ''), true);
        if (!is_array($decoded)) { continue; }
        foreach ($decoded as $item) {
            $bucket[] = [
                'value'     => is_scalar($item) ? (string) $item : json_encode($item),
                'log_type'  => $r['log_type'],
                'report_id' => (int) $r['report_id'],
                'when'      => $r['created_at'],
            ];
        }
    }
    unset($bucket);
}

// Show success message after redirect
if (isset($_GET['updated']) && $_GET['updated'] == '1') {
    $notice = 'Configuration updated successfully. Tags and settings have been saved.';

    // The Web GUI restriction is queued separately and can decline to apply.
    // Say so rather than letting the save look wholly successful.
    $warn = (string) ($_GET['policy_warn'] ?? '');
    if ($warn === 'no_manager_address') {
        $notice .= ' Web GUI restriction was NOT applied: this server could not determine its '
                 . 'own address, and applying the rule without it would lock OPNManager out of '
                 . 'the firewall. Set the manager FQDN in Settings.';
    } elseif (str_starts_with($warn, 'unparsed:')) {
        // Escaped once, where the notice is printed (it was escaped here too, so "<" showed as "&lt;").
        $notice .= ' Web GUI restriction was NOT applied: could not parse '
                 . substr($warn, 9) . '. No rules were changed.';
    } elseif ($warn === 'queue_failed') {
        $notice .= ' Web GUI restriction could not be queued; no rules were changed.';
    }
}

// Handle alert policy updates
//
// "Inherit" deletes the row rather than storing a third state, so a scope that
// is not overridden has no row at all and the resolution order stays a simple
// most-specific-wins lookup. A per-object mute is only ever a mute: ticking a
// tunnel cannot turn an alert on that the firewall or the global policy has
// switched off, which keeps the specific-beats-general rule from becoming a way
// to accidentally re-enable something deliberately silenced elsewhere.
if ($_SERVER['REQUEST_METHOD'] === 'POST' && isset($_POST['save_alert_policy'])) {
    if (!csrf_verify($_POST['csrf_token'] ?? '')) {
        $notice = 'CSRF verification failed.';
    } elseif (!can('settings.manage')) {
        $notice = 'You do not have permission to change alert policy.';
    } else {
        $catalogue = alert_policy_catalogue();
        $changed = 0;
        foreach (($_POST['policy'] ?? []) as $type => $cfg) {
            if (!isset($catalogue[$type])) { continue; }   // not a condition we raise

            $state = $cfg['state'] ?? 'inherit';
            $threshold = trim((string)($cfg['threshold'] ?? ''));
            if ($threshold !== '' && !is_numeric($threshold)) { $threshold = ''; }

            if ($state === 'inherit' && $threshold === '') {
                alert_policy_clear($type, $id, null);
            } else {
                alert_policy_set($type, $id, null,
                                 $state !== 'off',
                                 $threshold === '' ? null : $threshold);
            }
            $changed++;

            if (($catalogue[$type]['scope'] ?? '') === 'object') {
                $muted = array_map('strval', (array)($cfg['mute'] ?? []));
                foreach (alert_policy_objects($type, $id) as $obj) {
                    if (in_array((string)$obj['k'], $muted, true)) {
                        alert_policy_set($type, $id, (string)$obj['k'], false, null, 'muted individually');
                    } else {
                        // Clear only a mute: a tunnel switched on from the VPN tab (3.101.1) keeps its choice.
                        $own = alert_policy_rows()["{$type}|{$id}|" . (string)$obj['k']] ?? null;
                        if ($own !== null && (int)$own['enabled'] === 0) {
                            alert_policy_clear($type, $id, (string)$obj['k']);
                        }
                    }
                }
            }
        }
        alert_policy_flush_cache();
        $notice = sprintf('Alert policy saved (%d condition%s).', $changed, $changed === 1 ? '' : 's');
        if (function_exists('audit_log')) {
            audit_log('alert.policy.updated', [
                'object_type' => 'firewall',
                'object_id'   => (string)$id,
                'firewall_id' => $id,
                'message'     => 'Alert policy updated',
            ]);
        }
    }
}

// Updates in the maintenance window (3.130.0, inc/window_updates.php): schedule one, cancel it, or set this
// firewall's automatic policy. All three require update.install, like the Update button.
if ($_SERVER['REQUEST_METHOD'] === 'POST' && isset($_POST['window_update_action'])) {
    require_once __DIR__ . '/inc/window_updates.php';
    if (!csrf_verify($_POST['csrf'] ?? '')) {
        $notice = 'CSRF verification failed.';
    } elseif (!can('update.install')) {
        $notice = 'You do not have permission to install updates.';
    } else {
        $op = (string)($_POST['wu_op'] ?? '');
        $tri = fn($v) => match ((string)$v) { 'on' => true, 'off' => false, default => null };
        if ($op === 'schedule') {
            $r = wu_schedule($id, !empty($_POST['reboot_if_required']));
            $notice = $r['ok'] ? 'Update scheduled for the next maintenance window.' : 'Not scheduled: ' . $r['error'];
        } elseif ($op === 'cancel') {
            $jobId = (int)($_POST['job_id'] ?? 0);
            $own = db()->prepare('SELECT firewall_id FROM window_update_jobs WHERE id = ?');
            $own->execute([$jobId]);
            $r = (int)$own->fetchColumn() === $id ? wu_cancel($jobId) : ['ok' => false, 'error' => 'Job not found'];
            $notice = $r['ok'] ? 'Maintenance-window update cancelled.' : 'Not cancelled: ' . $r['error'];
        } elseif ($op === 'policy') {
            wu_set_policy('firewall', $id, $tri($_POST['auto'] ?? ''), $tri($_POST['reboot'] ?? ''));
            $notice = 'Automatic update policy saved.';
        } else {
            $notice = 'Unknown action.';
        }
    }
}

// Handle configuration updates
if ($_SERVER['REQUEST_METHOD'] === 'POST' && isset($_POST['update_config'])) {
    // Check-in interval, customer, tags and allowed WebGUI IPs: this edits the
    // firewall.
    require_permission('firewall.manage');
    if (!csrf_verify($_POST['csrf'] ?? '')) {
        $notice = 'CSRF verification failed.';
    } else {
        $checkin_interval = (int)($_POST['checkin_interval'] ?? 180);
        $checkin_interval = max(30, min(3600, $checkin_interval));
        $speedtest_interval = (int)($_POST['speedtest_interval_hours'] ?? 4);
        if (!in_array($speedtest_interval, [0, 2, 4, 8, 12, 24])) {
            $speedtest_interval = 4;
        }
        // Customer and site go through the assignment service (3.90.1): this form used to write free-text
        // customer_name / customer_group, which left customer_id / site_id (what scoping, policies, reports and
        // map locations use) unchanged and out of step with the name shown.
        $assign_customer = (int)($_POST['customer_id'] ?? 0);
        $assign_site = (int)($_POST['site_id'] ?? 0);

        // Handle tags - support both multi-select array and comma-separated string
        $tags_array = $_POST['tags'] ?? [];
        if (is_array($tags_array)) {
            $tags_list = array_filter(array_map('trim', $tags_array));
        } else {
            $tags_list = array_filter(array_map('trim', explode(',', $tags_array)));
        }

        $allowed_webgui_ips = trim($_POST['allowed_webgui_ips'] ?? '');

        try {
            // The assignment is checked (and made) first: a refused one (a customer outside the scope, a site of
            // another customer) used to be refused only after the interval and Web GUI list had already been saved,
            // so "Not saved" was shown for a form that was half saved.
            if (isset($_POST['customer_id'])) {
                require_once __DIR__ . '/inc/customers.php';
                if ($assign_customer > 0 && !scope_can_customer($assign_customer)) {
                    throw new RuntimeException('Customer outside your scope');
                }
                $assign = save_firewall_assignment($id, $assign_customer ?: null, $assign_site ?: null);
                if (!$assign['ok']) {
                    throw new RuntimeException($assign['error']);
                }
            }

            // Update firewall basic fields
            $stmt = db()->prepare('UPDATE firewalls SET checkin_interval = ?, speedtest_interval_hours = ?, allowed_webgui_ips = ? WHERE id = ?');
            $stmt->execute([$checkin_interval, $speedtest_interval, $allowed_webgui_ips, $id]);

            // Handle tags - clear existing and insert new ones
            $stmt = db()->prepare('DELETE FROM firewall_tags WHERE firewall_id = ?');
            $stmt->execute([$id]);

            foreach ($tags_list as $tag_name) {
                // Get or create tag
                $stmt = db()->prepare('SELECT id FROM tags WHERE name = ?');
                $stmt->execute([$tag_name]);
                $tag_id = $stmt->fetchColumn();

                if (!$tag_id) {
                    // Create new tag with random color
                    $colors = ['#007bff', '#28a745', '#dc3545', '#ffc107', '#17a2b8', '#6f42c1', '#e83e8c', '#fd7e14'];
                    $color = $colors[array_rand($colors)];
                    $stmt = db()->prepare('INSERT INTO tags (name, color) VALUES (?, ?)');
                    $stmt->execute([$tag_name, $color]);
                    $tag_id = db()->lastInsertId();
                }

                // Link tag to firewall
                $stmt = db()->prepare('INSERT IGNORE INTO firewall_tags (firewall_id, tag_id) VALUES (?, ?)');
                $stmt->execute([$id, $tag_id]);
            }

            error_log("Tags saved for FW$id: " . implode(', ', $tags_list) . " (" . count($tags_list) . " tags)");

            // Apply the Web GUI access restriction when the list changes.
            // Queued through the agent like every other firewall change; it
            // takes effect on the next check-in.
            if ($allowed_webgui_ips !== ($firewall['allowed_webgui_ips'] ?? '')) {
                require_once __DIR__ . '/inc/agent_commands.php';
                require_once __DIR__ . '/inc/firewall_policy.php';

                $parsed = policy_parse_ip_list($allowed_webgui_ips);

                if ($parsed['rejected']) {
                    // Refuse rather than silently dropping an entry: a list the
                    // operator believes is permitted, minus a typo, is how you
                    // lock somebody out.
                    $policy_warning = 'unparsed:' . implode(' ', array_slice($parsed['rejected'], 0, 5));
                } else {
                    $manager_ip = opnmgr_manager_address();
                    $gui_port   = (int) ($firewall['web_port'] ?? 443);

                    try {
                        $script = policy_webgui_lockdown_script(
                            $parsed['ips'], $manager_ip, $gui_port, $parsed['ips'] !== []
                        );
                    } catch (RuntimeException $e) {
                        // No manager address means the permit list could not
                        // include us, which is the lockout this guards against.
                        error_log('Web GUI lockdown refused for firewall ' . $id . ': ' . $e->getMessage());
                        $policy_warning = 'no_manager_address';
                        $script = null;
                    }

                    $queued = $script === null ? ['ok' => true] : queue_firewall_command(
                        $id,
                        $script,
                        $parsed['ips'] === []
                            ? 'Remove Web GUI access restriction'
                            : 'Restrict Web GUI access to ' . count($parsed['ips']) . ' address(es)',
                        [
                            'is_raw'     => true,
                            'risk'       => 'HIGH',
                            'action'     => 'policy.webgui_lockdown',
                            'parameters' => ['addresses' => $parsed['ips'], 'port' => $gui_port],
                        ]
                    );

                    if (!($queued['ok'] ?? false)) {
                        error_log('Web GUI lockdown could not be queued for firewall ' . $id
                                . ': ' . ($queued['error'] ?? 'unknown'));
                        $policy_warning = 'queue_failed';
                    }
                }
            }

            // Log the update
            error_log("Configuration updated for firewall ID $id: checkin_interval=$checkin_interval, speedtest_interval={$speedtest_interval}h, customer_id=$assign_customer, site_id=$assign_site, tags=" . implode(',', $tags_list) . ", webgui_ips=$allowed_webgui_ips");

            // Redirect to same page to show updated data (Post/Redirect/Get pattern)
            $redirect = '/firewall_details.php?id=' . $id . '&updated=1';
            if (isset($policy_warning) && $policy_warning !== '') {
                $redirect .= '&policy_warn=' . urlencode($policy_warning);
            }
            header('Location: ' . $redirect);
            exit;
        } catch (RuntimeException $e) {
            // Assignment refusals (a site of another customer, a customer outside the scope) are shown as they are.
            $notice = 'Not saved: ' . $e->getMessage();
        } catch (Exception $e) {
            error_log("firewall_details.php error: " . $e->getMessage());
            $notice = 'An internal error occurred while updating configuration.';
        }
    }
}

include __DIR__ . '/inc/header.php';
?>
<link rel="stylesheet" href="/assets/css/pages/firewall_details.css?v=<?= rawurlencode(APP_VERSION) ?>">

            <div class="page-header"><h1><i class="fas fa-server me-2" aria-hidden="true"></i><?php echo htmlspecialchars($firewall['hostname']); ?></h1>
                <div class="page-actions">
                    <a href="/firewalls.php" class="btn btn-outline-secondary btn-sm">
                        <i class="fas fa-arrow-left me-1"></i>Back to Firewalls
                    </a>
                    <?php if (can('security.emergency_block')): ?><a href="/security_emergency.php?firewall_id=<?php echo (int)$firewall['id']; ?>" class="btn btn-outline-danger btn-sm"><i class="fas fa-ban me-1" aria-hidden="true"></i>Emergency block</a><?php endif; ?>
                    <a href="firewall_edit.php?id=<?php echo $firewall['id']; ?>" class="btn btn-warning btn-sm">
                        <i class="fas fa-edit me-1"></i>Edit
                    </a>
                    <button data-fd-click="rebootFirewall" class="btn btn-danger btn-sm" id="rebootBtn">
                        <i class="fas fa-power-off me-1"></i>Reboot
                    </button>
                    <button data-fd-click="resetAgent" class="btn btn-info btn-sm" id="resetAgentBtn" title="Force agent to restart">
                        <i class="fas fa-sync me-1"></i>Reset Agent
                    </button>
                </div>
                <p class="page-description">Firewall details: status, telemetry, backups, analysis, network tools, VPN, command log, security and alert policy.</p></div>

            <?php if (firewall_never_checked_in($firewall, $agents)): ?>
            <div class="alert alert-warning" role="status" id="pendingEnrol">
                <strong><i class="fas fa-hourglass-half me-1" aria-hidden="true"></i>This firewall has not checked in yet.</strong>
                Its agent is not installed, or has not enrolled. Issue an enrollment key and run the command for its platform, as root, on the firewall.
                <?php if (can('firewall.enroll')): ?>
                <div class="mt-2">
                    <button type="button" class="btn btn-sm btn-primary" data-enroll-firewall="<?php echo (int)$firewall['id']; ?>"
                            data-csrf="<?php echo htmlspecialchars(csrf_token()); ?>" data-target="pendingEnrolResult"
                            data-fd-click="generateForFirewall"><i class="fas fa-key me-1" aria-hidden="true"></i>Generate enrollment key</button>
                    <?php if (isAdmin()): ?>
                    <a class="btn btn-sm btn-outline-secondary ms-1" href="/add_firewall_page.php?firewall=<?php echo (int)$firewall['id']; ?>#install"><i class="fas fa-book me-1" aria-hidden="true"></i>Install guide</a>
                    <?php endif; ?>
                </div>
                <div id="pendingEnrolResult" class="d-none mt-2">
                    <p class="small mb-1" data-install-status aria-live="polite"></p>
                    <p class="small mb-1">Expires <span data-install-expires></span>. Run the command for the firewall's platform as root.</p>
                    <?php
                    $pending_opn = agent_install_command();
                    $pending_opn_ph = agent_install_command(['enroll_key_placeholder' => true]);
                    $pending_pf = pfsense_install_command();
                    $pending_pf_ph = pfsense_install_command(['enroll_key_placeholder' => true]);
                    ?>
                    <div class="small fw-bold mt-2">OPNsense</div>
                    <?php echo agent_install_code_html($pending_opn, $pending_opn['ok'] ? $pending_opn_ph['command'] : null); ?>
                    <div class="small fw-bold mt-2">pfSense CE / Plus</div>
                    <?php echo agent_install_code_html($pending_pf, $pending_pf['ok'] ? $pending_pf_ph['command'] : null); ?>
                </div>
                <?php else: ?>
                <p class="mb-0 mt-1 small">An administrator or technician can issue an enrollment key here.</p>
                <?php endif; ?>
            </div>
            <script src="/assets/js/agent_install.js?v=<?php echo rawurlencode(APP_VERSION); ?>"></script>
            <?php endif; ?>

            <div class="card">
                <div class="card-body">
                    
                    <?php if (isset($notice)): ?>
                        <div class="alert alert-success alert-dismissible fade show" role="alert">
                            <i class="fas fa-check-circle me-2"></i><?php echo htmlspecialchars($notice); ?>
                            <button type="button" class="btn-close" data-bs-dismiss="alert" aria-label="Close"></button>
                        </div>
                    <?php endif; ?>
                    
                    <!-- Navigation Tabs -->
                    <ul class="nav nav-tabs mb-4" id="firewallTabs" role="tablist">
                        <li class="nav-item" role="presentation">
                            <button class="nav-link active" id="overview-tab" data-bs-toggle="tab" data-bs-target="#overview" type="button" role="tab">
                                <i class="fas fa-dashboard me-2"></i>Overview
                            </button>
                        </li>
                        <li class="nav-item" role="presentation">
                            <button class="nav-link" id="backups-tab" data-bs-toggle="tab" data-bs-target="#backups" type="button" role="tab">
                                <i class="fas fa-save me-2"></i>Backups
                            </button>
                        </li>
                        <li class="nav-item" role="presentation">
                            <button class="nav-link" id="ai-tab" data-bs-toggle="tab" data-bs-target="#ai" type="button" role="tab">
                                <i class="fas fa-brain me-2"></i>AI Analysis
                            </button>
                        </li>
                        <li class="nav-item" role="presentation">
                            <button class="nav-link" id="network-tab" data-bs-toggle="tab" data-bs-target="#network" type="button" role="tab">
                                <i class="fas fa-network-wired me-2"></i>Network Tools
                            </button>
                        </li>
                        <?php if (can('vpn.view')): ?>
                        <li class="nav-item" role="presentation">
                            <button class="nav-link" id="vpn-tab" data-bs-toggle="tab" data-bs-target="#vpn" type="button" role="tab">
                                <i class="fas fa-shield-halved me-2"></i>VPN
                            </button>
                        </li>
                        <?php endif; ?>
                        <li class="nav-item" role="presentation">
                            <button class="nav-link" id="commands-tab" data-bs-toggle="tab" data-bs-target="#commands" type="button" role="tab">
                                <i class="fas fa-terminal me-2"></i>Command Log
                            </button>
                        </li>

                        <li class="nav-item" role="presentation">
                            <button class="nav-link" id="security-tab" data-bs-toggle="tab" data-bs-target="#security" type="button" role="tab">
                                <i class="fas fa-lock me-2"></i>Security
                            </button>
                        </li>
                        <li class="nav-item" role="presentation">
                            <button class="nav-link" id="alerts-tab" data-bs-toggle="tab" data-bs-target="#alertpolicy" type="button" role="tab">
                                <i class="fas fa-bell me-2"></i>Alerts
                            </button>
                        </li>
                        <?php if (can('config.search')): ?>
                        <li class="nav-item" role="presentation">
                            <!-- policy.rules_ui: read-only rule viewer, a page of its own (parsing a backup on every details load is wasted work). -->
                            <a class="nav-link" id="rules-tab" href="/rules.php?id=<?php echo (int)$firewall['id']; ?>" title="Filter and NAT rules from the newest configuration backup (read-only)">
                                <i class="fas fa-list-ol me-2"></i>Rules
                            </a>
                        </li>
                        <?php endif; ?>
                    </ul>

                    <!-- Tab Content -->
                    <div class="tab-content" id="firewallTabsContent">
                        <!-- Overview Tab -->
                        <div class="tab-pane fade show active" id="overview" role="tabpanel">
                    
                    <!-- System Statistics -->
                    <div class="row mb-4">
                        <div class="col-12">
                            <div class="card p-4 border border-secondary">
                                <div class="d-flex justify-content-between align-items-center mb-3">
                                    <h2 class="h6 fw-bold mb-0 text-xl">
                                        <i class="fas fa-chart-area me-2"></i>System Statistics
                                    </h2>
                                    <div>
                                        <label for="timeFrameSelect" class="text-muted me-2 text-md">Time Frame:</label>
                                        <select id="timeFrameSelect" class="form-select form-select-sm d-inline-block w-auto" data-fd-change="updateCharts">
                                            <option value="1">1 Hour</option>
                                            <option value="4">4 Hours</option>
                                            <option value="12">12 Hours</option>
                                            <option value="24" selected>24 Hours</option>
                                            <option value="168">1 Week</option>
                                            <option value="720">30 Days</option>
                                        </select>
                                    </div>
                                </div>
                                
                                <div class="row">
                                    <!-- Traffic Graph -->
                                    <div class="col-md-6 mb-3">
                                        <div class="p-3 rounded">
                                            <h2 class="h6 text-muted mb-2 text-md">
                                                <i class="fas fa-network-wired me-1"></i> WAN Traffic <span id="trafficTimeLabel"></span>
                                            </h2>
                                            <div class="chart-box">
                                                <canvas id="trafficChart" role="img" aria-label="Chart: WAN traffic over the selected time frame"></canvas>
                                            </div>
                                            <!-- Stats Section -->
                                            <div class="mt-3 pt-3 border-top-subtle">
                                                <div class="row text-center">
                                                    <div class="col-6">
                                                        <div class="mb-2">
                                                            <span class="text-success text-xs fw-semibold">Inbound</span>
                                                        </div>
                                                        <div class="text-xs">
                                                            <span class="me-2" class="text-muted">Avg: <span id="trafficInAvg" class="fw-medium">--</span></span>
                                                            <span class="me-2" class="text-muted">Peak: <span id="trafficInPeak" class="fw-medium">--</span></span>
                                                            <span class="text-muted">Low: <span id="trafficInLow" class="fw-medium">--</span></span>
                                                        </div>
                                                    </div>
                                                    <div class="col-6">
                                                        <div class="mb-2">
                                                            <span class="text-primary text-xs fw-semibold">Outbound</span>
                                                        </div>
                                                        <div class="text-xs">
                                                            <span class="me-2" class="text-muted">Avg: <span id="trafficOutAvg" class="fw-medium">--</span></span>
                                                            <span class="me-2" class="text-muted">Peak: <span id="trafficOutPeak" class="fw-medium">--</span></span>
                                                            <span class="text-muted">Low: <span id="trafficOutLow" class="fw-medium">--</span></span>
                                                        </div>
                                                    </div>
                                                </div>
                                            </div>
                                        </div>
                                    </div>
                                    
                                    <!-- CPU Graph -->
                                    <div class="col-md-6 mb-3">
                                        <div class="p-3 rounded">
                                            <h2 class="h6 text-muted mb-2 text-md">
                                                <i class="fas fa-microchip me-1"></i> CPU Usage
                                            </h2>
                                            <div class="chart-box">
                                                <canvas id="cpuChart" role="img" aria-label="Chart: CPU usage over the selected time frame"></canvas>
                                            </div>
                                            <!-- Stats Section -->
                                            <div class="mt-3 pt-3 border-top-subtle">
                                                <div class="text-center">
                                                    <div class="text-xs">
                                                        <span class="me-3" class="text-muted">Avg: <span id="cpuAvg" class="fw-medium">--</span></span>
                                                        <span class="me-3" class="text-muted">Peak: <span id="cpuPeak" class="fw-medium">--</span></span>
                                                        <span class="text-muted">Low: <span id="cpuLow" class="fw-medium">--</span></span>
                                                    </div>
                                                </div>
                                            </div>
                                        </div>
                                    </div>
                                    
                                    <!-- Memory Graph -->
                                    <div class="col-md-6 mb-3">
                                        <div class="p-3 rounded">
                                            <h2 class="h6 text-muted mb-2 text-md">
                                                <i class="fas fa-memory me-1"></i> Memory Usage
                                            </h2>
                                            <div class="chart-box">
                                                <canvas id="memoryChart" role="img" aria-label="Chart: Memory usage over the selected time frame"></canvas>
                                            </div>
                                            <!-- Stats Section -->
                                            <div class="mt-3 pt-3 border-top-subtle">
                                                <div class="text-center">
                                                    <div class="text-xs">
                                                        <span class="me-3" class="text-muted">Avg: <span id="memoryAvg" class="fw-medium">--</span></span>
                                                        <span class="me-3" class="text-muted">Peak: <span id="memoryPeak" class="fw-medium">--</span></span>
                                                        <span class="text-muted">Low: <span id="memoryLow" class="fw-medium">--</span></span>
                                                    </div>
                                                </div>
                                            </div>
                                        </div>
                                    </div>
                                    
                                    <!-- Disk Graph -->
                                    <div class="col-md-6 mb-3">
                                        <div class="p-3 rounded">
                                            <h2 class="h6 text-muted mb-2 text-md">
                                                <i class="fas fa-hdd me-1"></i> Disk Usage
                                            </h2>
                                            <div class="chart-box">
                                                <canvas id="diskChart" role="img" aria-label="Chart: Disk usage over the selected time frame"></canvas>
                                            </div>
                                            <!-- Stats Section -->
                                            <div class="mt-3 pt-3 border-top-subtle">
                                                <div class="text-center">
                                                    <div class="text-xs">
                                                        <span class="me-3" class="text-muted">Avg: <span id="diskAvg" class="fw-medium">--</span></span>
                                                        <span class="me-3" class="text-muted">Peak: <span id="diskPeak" class="fw-medium">--</span></span>
                                                        <span class="text-muted">Low: <span id="diskLow" class="fw-medium">--</span></span>
                                                    </div>
                                                </div>
                                            </div>
                                        </div>
                                    </div>
                                    
                                    <!-- Latency Graph -->
                                    <div class="col-md-6 mb-3">
                                        <div class="p-3 rounded">
                                            <h2 class="h6 text-muted mb-2 text-md">
                                                <i class="fas fa-stopwatch me-1"></i> Latency (ms) <span id="latencyTimeLabel" class="text-muted small"></span>
                                            </h2>
                                            <div class="chart-box">
                                                <canvas id="latencyChart" role="img" aria-label="Chart: Gateway latency over the selected time frame"></canvas>
                                            </div>
                                            <!-- Stats Section -->
                                            <div class="mt-3 pt-3 border-top-subtle">
                                                <div class="text-center">
                                                    <div class="text-xs">
                                                        <span class="me-3" class="text-muted">Avg: <span id="latencyAvg" class="fw-medium">--</span></span>
                                                        <span class="me-3" class="text-muted">Peak: <span id="latencyPeak" class="fw-medium">--</span></span>
                                                        <span class="text-muted">Low: <span id="latencyLow" class="fw-medium">--</span></span>
                                                    </div>
                                                </div>
                                            </div>
                                        </div>
                                    </div>
                                    
                                    <!-- SpeedTest Graph -->
                                    <div class="col-md-6 mb-3">
                                        <div class="p-3 rounded">
                                            <div class="d-flex justify-content-between align-items-center mb-2">
                                                <h2 class="h6 text-muted mb-0 text-md">
                                                    <i class="fas fa-tachometer-alt me-1"></i> SpeedTest Results (Mbps) <span id="speedtestTimeLabel" class="text-muted small"></span>
                                                </h2>
                                                <button id="speedtestButton" class="btn btn-sm btn-outline-info" data-fd-click="triggerSpeedtest">
                                                    <i class="fas fa-play me-1"></i> Run Now
                                                </button>
                                            </div>
                                            <div class="fd-chart-box-speed">
                                                <canvas id="speedtestChart" role="img" aria-label="Chart: Speed test results over the selected time frame"></canvas>
                                            </div>
                                            <!-- Stats Section -->
                                            <div class="mt-3 pt-3 border-top-subtle">
                                                <div class="row text-center">
                                                    <div class="col-6">
                                                        <div class="mb-2">
                                                            <span class="text-success text-xs fw-semibold">Download</span>
                                                        </div>
                                                        <div class="text-xs">
                                                            <span class="me-2" class="text-muted">Avg: <span id="downloadAvg" class="fw-medium">--</span></span>
                                                            <span class="me-2" class="text-muted">Peak: <span id="downloadPeak" class="fw-medium">--</span></span>
                                                            <span class="text-muted">Low: <span id="downloadLow" class="fw-medium">--</span></span>
                                                        </div>
                                                    </div>
                                                    <div class="col-6">
                                                        <div class="mb-2">
                                                            <span class="text-warning text-xs fw-semibold">Upload</span>
                                                        </div>
                                                        <div class="text-xs">
                                                            <span class="me-2" class="text-muted">Avg: <span id="uploadAvg" class="fw-medium">--</span></span>
                                                            <span class="me-2" class="text-muted">Peak: <span id="uploadPeak" class="fw-medium">--</span></span>
                                                            <span class="text-muted">Low: <span id="uploadLow" class="fw-medium">--</span></span>
                                                        </div>
                                                    </div>
                                                </div>
                                                <div id="speedtestNote" class="text-muted mt-2 text-xs"></div>
                                            </div>
                                        </div>
                                    </div>
                                </div>
                            </div>
                        </div>
                    </div>
                    
                    <!-- Basic Information -->
                    <div class="row mb-4">
                        <div class="col-md-12">
                            <div class="card p-4 border border-secondary">
                                <h2 class="h6 fw-bold mb-3 text-xl">Basic Information</h2>
                                <div class="row">
                                    <div class="col-md-6">
                                        <div class="mb-2">
                                            <strong>Hostname:</strong>
                                            <span><?php echo htmlspecialchars($firewall['hostname']); ?></span>
                                        </div>
                                        <div class="mb-2">
                                            <strong>IP Address:</strong>
                                            <span><?php echo htmlspecialchars($firewall['wan_ip'] ?? 'N/A'); ?></span>
                                        </div>
                                        <div class="mb-2">
                                            <strong>Hardware ID:</strong>
                                            <span><?php echo htmlspecialchars($firewall['hardware_id'] ?? 'Not set'); ?></span>
                                        </div>
                                        <div class="mb-2">
                                            <strong>Customer:</strong>
                                            <span><?php echo htmlspecialchars($firewall['customer_name'] ?: 'N/A'); ?><?php
                                                if (!empty($firewall['site_id'])) {
                                                    $sn = db()->prepare('SELECT name FROM sites WHERE id = ?');
                                                    $sn->execute([(int)$firewall['site_id']]);
                                                    $snv = $sn->fetchColumn();
                                                    if ($snv !== false) { echo ' / ' . htmlspecialchars((string)$snv); }
                                                } ?></span>
                                        </div>
                                    </div>
                                    <div class="col-md-6">
                                        <div class="mb-2">
                                            <strong>Status:</strong>
                                            <?php
                                            $status = $firewall['agent_status'] ?? $firewall['status'] ?? 'unknown';
                                            $status_class = $status === 'online' ? 'text-success' : ($status === 'offline' ? 'text-danger' : 'text-warning');
                                            ?>
                                            <span class="<?php echo $status_class; ?> fw-bold text-xl"><?php echo htmlspecialchars(ucfirst($status)); ?></span>
                                        </div>
                                        <div class="mb-2">
                                            <strong>Version:</strong>
                                            <span><?php echo htmlspecialchars($firewall['agent_version'] ?? $firewall['version'] ?? 'N/A'); ?></span>
                                        </div>
                                    </div>
                                </div>
                            </div>
                        </div>
                    </div>
                    
                    <!-- Agent Information -->
                    <div class="row mb-4">
                        <div class="col-md-12">
                            <div class="card p-4 border border-secondary">
                                <h2 class="h6 fw-bold mb-3 text-xl">Agent Information</h2>
                                <div class="row">
                                    <div class="col-md-6">
                                        <?php if (isset($agents['primary'])): 
                                            $primary = $agents['primary'];
                                            $status_class = $primary['status'] === 'online' ? 'success' : 'danger';
                                            $status_dot = $primary['status'] === 'online' ? '●' : '○';
                                        ?>
                                        <div class="mb-3">
                                            <strong>
                                                <span class="text-<?php echo $status_class; ?>"><?php echo $status_dot; ?></span>
                                                Primary Agent:
                                            </strong><br>
                                            <span>Version: <?php echo htmlspecialchars($primary['agent_version']); ?></span>
                                            <?php
                                            $update_available = isUpdateAvailable($primary['agent_version']);
                                            if ($update_available):
                                            ?>
                                                <span class="badge bg-warning text-white ms-2 text-xs">
                                                    <i class="fa fa-arrow-circle-up"></i> Update Available (<?php echo LATEST_AGENT_VERSION; ?>)
                                                </span>
                                            <?php else: ?>
                                                <span class="badge bg-success ms-2 text-xs">
                                                    <i class="fa fa-check-circle"></i> Up to date
                                                </span>
                                            <?php endif; ?>
                                            <br>
                                            <small class="text-muted">Last checkin: <?php echo $primary['seconds_ago']; ?>s ago</small>
                                            <?php if ($update_available): ?>
                                                <br>
                                                <button class="btn btn-sm btn-warning mt-2" data-fd-click="updateAgent" data-id="<?php echo (int)$id; ?>">
                                                    <i class="fa fa-refresh"></i> Update Agent to <?php echo LATEST_AGENT_VERSION; ?>
                                                </button>
                                            <?php endif; ?>
                                        </div>
                                        <?php else: ?>
                                        <div class="mb-3">
                                            <strong><span class="text-danger">○</span> Primary Agent:</strong><br>
                                            <span>Not connected</span>
                                        </div>
                                        <?php endif; ?>
                                        
                                        <div class="mb-2">
                                            <strong>WAN IP:</strong>
                                            <span><?php echo htmlspecialchars(($agents['primary']['wan_ip'] ?? $firewall['wan_ip']) ?? 'N/A'); ?></span>
                                        </div>
                                        <?php if (!empty($firewall['wan_netmask']) || !empty($firewall['wan_gateway'])): ?>
                                        <div class="mb-2">
                                            <strong>WAN Subnet:</strong>
                                            <span><?php echo htmlspecialchars($firewall['wan_netmask'] ?? 'N/A'); ?></span>
                                        </div>
                                        <div class="mb-2">
                                            <strong>WAN Gateway:</strong>
                                            <span><?php echo htmlspecialchars($firewall['wan_gateway'] ?? 'N/A'); ?></span>
                                        </div>
                                        <div class="mb-2">
                                            <strong>WAN DNS Primary:</strong>
                                            <span><?php echo htmlspecialchars($firewall['wan_dns_primary'] ?? 'N/A'); ?></span>
                                        </div>
                                        <?php if (!empty($firewall['wan_dns_secondary'])): ?>
                                        <div class="mb-2">
                                            <strong>WAN DNS Secondary:</strong>
                                            <span><?php echo htmlspecialchars($firewall['wan_dns_secondary']); ?></span>
                                        </div>
                                        <?php endif; ?>
                                        <?php endif; ?>
                                        <div class="mb-2">
                                            <strong>LAN IP:</strong>
                                            <span><?php echo htmlspecialchars(($agents['primary']['lan_ip'] ?? $firewall['lan_ip'] ?? $firewall['ip_address']) ?? 'N/A'); ?></span>
                                        </div>
                                        <?php if (!empty($firewall['lan_netmask']) || !empty($firewall['lan_network'])): ?>
                                        <div class="mb-2">
                                            <strong>LAN Subnet:</strong>
                                            <span><?php echo htmlspecialchars($firewall['lan_netmask'] ?? 'N/A'); ?></span>
                                        </div>
                                        <div class="mb-2">
                                            <strong>LAN Network:</strong>
                                            <span><?php echo htmlspecialchars($firewall['lan_network'] ?? 'N/A'); ?></span>
                                        </div>
                                        <?php endif; ?>
                                        <?php if (!empty($wan_stats)): ?>
                                        <div class="mt-3 pt-3 border-top-subtle">
                                            <strong class="d-block mb-2"><i class="fas fa-ethernet me-1"></i> Interface Status:</strong>
                                            <?php foreach ($wan_stats as $iface): ?>
                                            <div class="mb-2 p-2 rounded fd-iface">
                                                <div class="d-flex justify-content-between align-items-center">
                                                    <span class="fw-bold"><?php echo htmlspecialchars($iface['interface_name']); ?></span>
                                                    <span class="badge <?php echo ($iface['status'] === 'active') ? 'bg-success' : 'bg-danger'; ?>">
                                                        <?php echo htmlspecialchars($iface['status']); ?>
                                                    </span>
                                                </div>
                                                <?php if (!empty($iface['ip_address'])): ?>
                                                <small><?php echo htmlspecialchars($iface['ip_address']); ?></small>
                                                <?php endif; ?>
                                                <div class="d-flex justify-content-between mt-1 text-xs">
                                                    <span class="text-success"><i class="fas fa-arrow-down me-1"></i>RX: <?php echo number_format($iface['rx_bytes'] / 1073741824, 2); ?> GB</span>
                                                    <span class="text-primary"><i class="fas fa-arrow-up me-1"></i>TX: <?php echo number_format($iface['tx_bytes'] / 1073741824, 2); ?> GB</span>
                                                </div>
                                                <?php if ($iface['rx_errors'] > 0 || $iface['tx_errors'] > 0): ?>
                                                <div class="text-warning mt-1 text-xs">
                                                    <i class="fas fa-exclamation-triangle me-1"></i>Errors: RX <?php echo number_format($iface['rx_errors']); ?> / TX <?php echo number_format($iface['tx_errors']); ?>
                                                </div>
                                                <?php endif; ?>
                                            </div>
                                            <?php endforeach; ?>
                                        </div>
                                        <?php endif; ?>
                                    </div>
                                    <div class="col-md-6">
                                        <div class="mb-3 fd-callout fd-callout-info">
                                            <strong><i class="fas fa-wrench"></i> Agent Maintenance:</strong><br>
                                            <small>Fix, update, or reinstall the agent via SSH</small><br>
                                            <button class="btn btn-sm btn-info mt-2" data-fd-click="repairAgent" id="repairAgentBtn">
                                                <i class="fas fa-tools"></i> Update/Repair Agent
                                            </button>
                                        </div>

                                        <?php
                                        // Reinstall command for THIS firewall.
                                        //
                                        // Carries this firewall's hardware id, so a box that has lost its
                                        // identity rejoins as this record rather than enrolling as a new
                                        // one. The installer never overwrites an id already present, so
                                        // running this on a working firewall changes nothing about who it
                                        // is - it reinstalls the agent and leaves configuration, hardware
                                        // id and stored credentials alone.
                                        //
                                        // It exists because the alternative, when an agent stops, is an
                                        // operator at a console composing this from memory.
                                        // Built by agent_install_command(), which shows it only when the
                                        // agent package is verified and staged, and adds its checksum.
                                        $reinstall_hwid = (string)($firewall['hardware_id'] ?? '');
                                        // A pfSense firewall gets the pfSense installer (the OPNsense one refuses pfSense).
                                        $reinstall_opts = [
                                            'hardware_id' => (string)($firewall['hardware_id'] ?? ''),
                                            'multiline'   => true,
                                        ];
                                        $reinstall = (($firewall['agent_flavor'] ?? '') === 'pfsense-agent' || ($firewall['platform_family'] ?? '') === 'pfsense')
                                            ? pfsense_install_command($reinstall_opts)
                                            : agent_install_command($reinstall_opts);
                                        if (!$reinstall['ok'] && $reinstall['code'] !== 'manager_url'):
                                            echo agent_install_unavailable_html($reinstall);
                                        endif;
                                        if ($reinstall['ok']):
                                            $reinstall_cmd = $reinstall['command'];
                                        ?>
                                        <div class="mb-3 fd-callout fd-callout-muted">
                                            <div class="d-flex justify-content-between align-items-start">
                                                <div>
                                                    <strong><i class="fas fa-terminal"></i> Reinstall at the console:</strong><br>
                                                    <small>Run on <?php echo htmlspecialchars($firewall['hostname']); ?> when it cannot be reached. Keeps its identity, settings and history.</small>
                                                </div>
                                                <button class="btn btn-sm btn-outline-secondary flex-shrink-0 ms-2"
                                                        data-fd-click="copyReinstallCmd" title="Copy to clipboard">
                                                    <i class="fas fa-copy"></i> Copy
                                                </button>
                                            </div>
                                            <pre id="reinstallCmd" class="mt-2 mb-0 p-2 fd-reinstall-cmd"><?php echo htmlspecialchars($reinstall_cmd); ?></pre>
                                            <?php if (!preg_match('/^[0-9a-f]{32}$/', $reinstall_hwid)): ?>
                                            <small class="text-warning d-block mt-1">
                                                <i class="fas fa-exclamation-triangle"></i>
                                                This firewall has no hardware ID recorded, so the command cannot bind a
                                                rebuilt box back to this record - it would enrol as a new firewall.
                                            </small>
                                            <?php endif; ?>
                                        </div>
                                        <?php elseif ($reinstall['code'] === 'manager_url'): ?>
                                        <div class="mb-3 text-muted text-sm">
                                            <i class="fas fa-info-circle"></i>
                                            Set this manager's URL in Settings to show a reinstall command.
                                        </div>
                                        <?php endif; ?>
                                    </div>
                                </div>
                            </div>
                        </div>
                    </div>
                    
                    <!-- On-Demand Secure Tunnel Connection -->
                    <div class="row mb-4">
                        <div class="col-md-12">
                            <div class="card p-4 border-success fd-tunnel-card">
                                <div class="row align-items-center">
                                    <div class="col-md-8">
                                        <h2 class="h6 fw-bold mb-2 text-xl">
                                            <i class="fas fa-link me-2 fd-tone-success"></i>Secure SSH Tunnel Access
                                        </h2>
                                        <p class="mb-0 text-md">
                                            <i class="fas fa-check me-1 fd-tone-success"></i>Encrypted on-demand tunnel to firewall web interface
                                        </p>
                                        <small class="text-muted d-block mt-1">
                                            <i class="fas fa-shield-alt me-1"></i>No exposed ports • Session timeout: 30 minutes • Automatic cleanup
                                        </small>
                                    </div>
                                    <div class="col-md-4 text-end">
                                        <?php if (isset($agents['primary']) && $agents['primary']["status"] == "online"): ?>
                                            <button data-fd-click="connectViaOnDemandTunnel" data-id="<?php echo (int)$firewall["id"]; ?>"
                                               class="btn btn-success btn-lg">
                                                <i class="fas fa-link me-2"></i>Open Firewall
                                            </button>
                                        <?php else: ?>
                                            <button class="btn btn-secondary btn-lg" disabled title="Primary agent must be online">
                                                <i class="fas fa-unlink me-2"></i>Unavailable
                                            </button>
                                        <?php endif; ?>
                                    </div>
                                </div>
                            </div>
                        </div>
                    </div>

                    <!-- Configuration -->
                    <div class="row">
                        <div class="col-md-12">
                            <div class="card p-4 border border-secondary">
                                <h2 class="h6 fw-bold mb-3 text-xl">Configuration</h2>
                                <form method="post">
                                    <input type="hidden" name="csrf" value="<?php echo csrf_token(); ?>">
                                    <div class="row">
                                        <div class="col-md-4">
                                            <div class="mb-3">
                                                <label for="checkin_interval" class="form-label fw-bold">Check-in Interval (seconds)</label>
                                                <input type="number" name="checkin_interval" id="checkin_interval" class="form-control"
                                                       value="<?php echo htmlspecialchars($firewall['checkin_interval'] ?? 180); ?>"
                                                       min="30" max="3600">
                                                <small>How often this firewall should check in (30 seconds to 1 hour)</small>
                                            </div>
                                        </div>
                                        <div class="col-md-4">
                                            <div class="mb-3">
                                                <label for="speedtest_interval_hours" class="form-label fw-bold">Speedtest Interval</label>
                                                <?php $st_interval = (int)($firewall['speedtest_interval_hours'] ?? 4); ?>
                                                <select name="speedtest_interval_hours" id="speedtest_interval_hours" class="form-select">
                                                    <option value="2" <?php echo $st_interval === 2 ? 'selected' : ''; ?>>Every 2 hours</option>
                                                    <option value="4" <?php echo $st_interval === 4 ? 'selected' : ''; ?>>Every 4 hours</option>
                                                    <option value="8" <?php echo $st_interval === 8 ? 'selected' : ''; ?>>Every 8 hours</option>
                                                    <option value="12" <?php echo $st_interval === 12 ? 'selected' : ''; ?>>Every 12 hours</option>
                                                    <option value="24" <?php echo $st_interval === 24 ? 'selected' : ''; ?>>Every 24 hours</option>
                                                    <option value="0" <?php echo $st_interval === 0 ? 'selected' : ''; ?>>Disabled</option>
                                                </select>
                                                <small>How often to run automatic speedtests</small>
                                            </div>
                                        </div>
                                        <?php require_once __DIR__ . '/inc/customers.php'; $d_cust = (int)($firewall['customer_id'] ?? 0); $d_site = (int)($firewall['site_id'] ?? 0); ?>
                                        <div class="col-md-4">
                                            <div class="mb-3">
                                                <label for="d_customer_id" class="form-label fw-bold">Customer</label>
                                                <select name="customer_id" id="d_customer_id" class="form-select">
                                                    <option value="0">-- Unassigned --</option>
                                                    <?php foreach (customer_list() as $c): ?>
                                                        <option value="<?php echo (int)$c['id']; ?>" <?php echo $d_cust === (int)$c['id'] ? 'selected' : ''; ?>><?php echo htmlspecialchars($c['name']); ?></option>
                                                    <?php endforeach; ?>
                                                </select>
                                                <small>Customers are managed on the Customers page.</small>
                                            </div>
                                        </div>
                                        <div class="col-md-4">
                                            <div class="mb-3">
                                                <label for="d_site_id" class="form-label fw-bold">Site</label>
                                                <select name="site_id" id="d_site_id" class="form-select">
                                                    <option value="0">-- No site --</option>
                                                    <?php foreach (site_list() as $st): ?>
                                                        <option value="<?php echo (int)$st['id']; ?>" data-customer="<?php echo (int)$st['customer_id']; ?>" <?php echo $d_site === (int)$st['id'] ? 'selected' : ''; ?>><?php echo htmlspecialchars($st['customer_name'] . ' / ' . $st['name']); ?></option>
                                                    <?php endforeach; ?>
                                                </select>
                                                <small>Optional. The site's address places the firewall on the map.</small>
                                            </div>
                                            <script nonce="<?= htmlspecialchars(csp_nonce()) ?>">
                                            (function () {
                                              var c = document.getElementById('d_customer_id'), s = document.getElementById('d_site_id');
                                              if (!c || !s) return;
                                              function sync() { Array.prototype.forEach.call(s.options, function (o) {
                                                if (o.value === '0') return; var m = c.value === '0' || o.dataset.customer === c.value; o.hidden = !m; if (!m && o.selected) s.value = '0'; }); }
                                              c.addEventListener('change', sync); sync();
                                            })();
                                            </script>
                                        </div>
                                        <div class="col-md-4">
                                            <div class="mb-3">
                                                <label class="form-label fw-bold">Tags</label>
                                                <div class="border border-secondary rounded p-2 fd-scroll-120">
                                                    <?php
                                                    $selected_tags = !empty($firewall['tag_names']) ? array_map('trim', explode(',', $firewall['tag_names'])) : [];
                                                    foreach ($all_tags as $tag):
                                                        $is_selected = in_array($tag['name'], $selected_tags);
                                                    ?>
                                                    <div class="form-check">
                                                        <input class="form-check-input" type="checkbox" name="tags[]"
                                                               value="<?php echo htmlspecialchars($tag['name']); ?>"
                                                               id="tag_<?php echo $tag['id']; ?>"
                                                               <?php echo $is_selected ? 'checked' : ''; ?>>
                                                        <label class="form-check-label" for="tag_<?php echo $tag['id']; ?>">
                                                            <span class="badge me-1" style="background-color: <?php echo htmlspecialchars($tag['color']); ?>;">&nbsp;</span>
                                                            <?php echo htmlspecialchars($tag['name']); ?>
                                                        </label>
                                                    </div>
                                                    <?php endforeach; ?>
                                                </div>
                                                <small>Check tags to assign to this firewall</small>
                                            </div>
                                        </div>
                                        <div class="col-md-6">
                                            <div class="mb-3">
                                                <div class="form-check form-switch">
                                                    <input class="form-check-input" type="checkbox" id="secure_outbound_toggle" 
                                                           <?php echo ($firewall['secure_outbound_lockdown'] ?? 0) ? 'checked' : ''; ?>>
                                                    <label class="form-check-label fw-bold" for="secure_outbound_toggle">
                                                        <i class="fas fa-lock me-2 fd-tone-warning"></i>Secure Outbound Lockdown
                                                    </label>
                                                    <div class="mt-2">
                                                        <small class="d-block mb-2">
                                                            <strong>What it does:</strong>
                                                        </small>
                                                        <small class="d-block">
                                                            ✓ Blocks ALL outbound except HTTP (80) and HTTPS (443)<br>
                                                            ✓ Forces DNS through Unbound on port 53<br>
                                                            ✓ Prevents tunnel/VPN abuse from LAN<br>
                                                            ✓ Logs all blocked traffic for audit trail
                                                        </small>
                                                    </div>
                                                </div>
                                            </div>
                                        </div>
                                        <div class="col-md-6">
                                            <div class="mb-3">
                                                <label for="allowed_webgui_ips" class="form-label fw-bold">
                                                    <i class="fas fa-shield-alt me-2 fd-tone-info"></i>Web GUI IP Lockdown
                                                </label>
                                                <input type="text" name="allowed_webgui_ips" id="allowed_webgui_ips" class="form-control"
                                                       value="<?php echo htmlspecialchars($firewall['allowed_webgui_ips'] ?? ''); ?>"
                                                       placeholder="192.168.1.100, 10.0.0.50">
                                                <small class="d-block mt-2">
                                                    <strong>Restricts the firewall's web GUI on WAN to these addresses.</strong><br>
                                                    &check; Comma-separated addresses or CIDRs (e.g. 203.0.113.10, 198.51.100.0/24)<br>
                                                    &check; This management server is always permitted, so a typo here cannot
                                                    cut OPNManager off from the firewall<br>
                                                    &check; LAN access is never restricted by this setting<br>
                                                    &check; Leave empty to remove the restriction<br>
                                                    <span class="text-muted">Applied by the agent on its next check-in.</span>
                                                </small>
                                            </div>
                                        </div>
<script nonce="<?= htmlspecialchars(csp_nonce()) ?>">
function connectViaOnDemandTunnel(firewallId) {
    // Open the on-demand proxy page in a new window
    const connectWindow = window.open(
        "/firewall_proxy_ondemand.php?id=" + firewallId,
        "_blank",
        'width=' + screen.availWidth + ',height=' + screen.availHeight + ',left=0,top=0,resizable=yes,scrollbars=yes'
    );
    
    if (!connectWindow) {
        alert("Popup blocked! Please allow popups for this site.");
    }
}
</script>

                                    </div>
                                    <button type="submit" name="update_config" class="btn btn-primary">
                                        <i class="fas fa-save me-1"></i>Update Configuration
                                    </button>
                                </form>
                            </div>
                        </div>
                    </div>
                    
                        </div><!-- End Overview Tab -->
                        
                        <!-- Commands Tab -->
                        <div class="tab-pane fade" id="commands" role="tabpanel">
                    <?php require_once __DIR__ . '/inc/window_updates_panel.php'; window_updates_panel($firewall, can('update.install')); ?>
                    
                    <!-- Command Log Section -->
                    <div class="row mb-4">
                        <div class="col-md-12">
                            <div class="card p-4 border border-secondary">
                                <div class="d-flex justify-content-between align-items-center mb-3">
                                    <h2 class="h6 fw-bold mb-0 text-xl">
                                        <i class="fas fa-terminal me-2"></i>Command Execution Log
                                    </h2>
                                    <div class="d-flex align-items-center">
                                        <label for="commandLogTimezone" class="me-2 small">Timezone:</label>
                                        <select id="commandLogTimezone" class="form-select form-select-sm w-auto fd-minw-120" data-fd-change="refreshCommandLogWithTimezone">
                                            <option value="America/New_York">EST/EDT</option>
                                            <option value="America/Chicago">CST/CDT</option>
                                            <option value="America/Denver">MST/MDT</option>
                                            <option value="America/Los_Angeles">PST/PDT</option>
                                            <option value="UTC">UTC</option>
                                            <option value="Europe/London">GMT/BST</option>
                                            <option value="Europe/Paris">CET/CEST</option>
                                            <option value="Asia/Tokyo">JST</option>
                                            <option value="Australia/Sydney">AEST</option>
                                        </select>
                                    </div>
                                </div>
                                
                                <div id="commandLogLoading" class="text-center py-2">
                                    <div class="spinner-border spinner-border-sm" role="status">
                                        <span class="visually-hidden">Loading...</span>
                                    </div>
                                    <span class="ms-2">Loading recent commands...</span>
                                </div>
                                
                                <div id="commandLogContainer" style="display: none;">
                                    <div class="table-responsive scroll-y-400">
                                        <table class="table table-hover table-sm">
                                            <thead>
                                                <tr>
                                                    <th scope="col">Time</th>
                                                    <th scope="col">Description</th>
                                                    <th scope="col">Status</th>
                                                    <th scope="col">Duration</th>
                                                    <th scope="col" class="text-end">Output</th>
                                                </tr>
                                            </thead>
                                            <tbody id="commandLogTableBody">
                                                <!-- Populated by JavaScript -->
                                            </tbody>
                                        </table>
                                    </div>
                                </div>
                                
                                <div id="noCommands" style="display: none;">
                                    <p class=" text-center py-3 mb-0">No recent commands found.</p>
                                </div>
                            </div>
                        </div>
                    </div>
                    
                        </div><!-- End Commands Tab -->
                        
                        <!-- Backups Tab -->
                        <div class="tab-pane fade" id="backups" role="tabpanel">
                    
                    <!-- Backup Management Section -->
                    <div class="row mb-4">
                        <div class="col-md-12">
                            <div class="card p-4 border border-secondary">
                                <div class="d-flex justify-content-between align-items-center mb-3">
                                    <h2 class="h6 fw-bold mb-0 text-xl">
                                        <i class="fas fa-save me-2"></i>Configuration Backups
                                    </h2>
                                    <button type="button" class="btn btn-success btn-sm" data-fd-click="createBackup">
                                        <i class="fas fa-plus me-1"></i>Create New Backup
                                    </button>
                                </div>
                                
                                <div id="backupsLoading" class="text-center py-4">
                                    <div class="spinner-border" role="status">
                                        <span class="visually-hidden">Loading...</span>
                                    </div>
                                    <p class=" mt-2">Loading backups...</p>
                                </div>
                                
                                <div id="backupsContainer" style="display: none;">
                                    <div class="table-responsive scroll-y-400">
                                        <table class="table table-hover">
                                            <thead>
                                                <tr>
                                                    <th scope="col">Date Created</th>
                                                    <th scope="col">Type</th>
                                                    <th scope="col">Size</th>
                                                    <th scope="col">Description</th>
                                                    <th scope="col" class="text-end">Actions</th>
                                                </tr>
                                            </thead>
                                            <tbody id="backupsTableBody">
                                                <!-- Populated by JavaScript -->
                                            </tbody>
                                        </table>
                                    </div>
                                    <div id="noBackups" style="display: none;">
                                        <p class=" text-center py-4">No backups found. Create your first backup to get started.</p>
                                    </div>
                                </div><!-- End backupsContainer -->
                            </div><!-- End card -->
                        </div><!-- End col -->
                    </div><!-- End row -->
                    
                    </div><!-- End Backups Tab -->
                    
                    <!-- AI Analysis Tab -->
                        <div class="tab-pane fade" id="ai" role="tabpanel" aria-labelledby="ai-tab">
                            
                            <!-- AI Scanning Section -->
                            <div class="card p-4 border border-primary mb-4">
                                <div class="d-flex justify-content-between align-items-center mb-3">
                                    <h2 class="h6 fw-bold mb-0 text-xl">
                                        <i class="fas fa-brain me-2 text-primary"></i>AI Security Analysis
                                    </h2>
                                    <button type="button" class="btn btn-primary btn-sm" data-fd-click="runManualScan">
                                        <i class="fas fa-play me-1"></i>Run Scan Now
                                    </button>
                                </div>

                                <!-- AI Settings Form -->
                                <div class="row mb-3">
                                    <div class="col-md-12">
                                        <div class="form-check form-switch mb-3">
                                            <input class="form-check-input" type="checkbox" id="autoScanEnabled" data-fd-change="saveAISettings">
                                            <label class="form-check-label" for="autoScanEnabled">
                                                Enable Automatic Scanning
                                            </label>
                                            <small class="d-block text-muted mt-1">AI scans will automatically include configuration and log analysis</small>
                                        </div>
                                    </div>
                                </div>

                                <div class="row">
                                    <div class="col-md-6 mb-3">
                                        <label class="form-label" for="scanFrequency">Scan Frequency</label>
                                        <select class="form-select" id="scanFrequency" data-fd-change="saveAISettings">
                                            <option value="daily">Daily</option>
                                            <option value="weekly">Weekly</option>
                                            <option value="monthly">Monthly</option>
                                        </select>
                                    </div>
                                    <div class="col-md-6 mb-3">
                                        <label class="form-label" for="preferredProvider">Preferred AI Provider</label>
                                        <select class="form-select" id="preferredProvider" data-fd-change="saveAISettings">
                                            <option value="">Use Default</option>
                                            <option value="openai">OpenAI (GPT-4)</option>
                                            <option value="anthropic">Anthropic (Claude)</option>
                                            <option value="google">Google Gemini</option>
                                            <option value="ollama">Ollama (Local)</option>
                                        </select>
                                    </div>
                                </div>

                                <!-- Last Scan Info -->
                                <div id="lastScanInfo" class="alert alert-dark border-secondary mb-0 mt-3">
                                    <div class="row">
                                        <div class="col-md-6">
                                            <small class="text-muted">Last Scan:</small><br>
                                            <span id="lastScanDate">Never</span>
                                        </div>
                                        <div class="col-md-6 text-end">
                                            <small class="text-muted">Next Scheduled:</small><br>
                                            <span id="nextScanDate">Not scheduled</span>
                                        </div>
                                    </div>
                                </div>

                                <!-- Scan Status -->
                                <div id="scanStatus" class="alert alert-info mt-3" role="status" style="display: none;">
                                    <div class="d-flex align-items-center">
                                        <div class="spinner-border spinner-border-sm me-2" role="status">
                                            <span class="visually-hidden">Scanning...</span>
                                        </div>
                                        <span id="scanStatusText">Initializing scan...</span>
                                    </div>
                                </div>

                                <!-- Recent Reports -->
                                <div id="recentReports" class="mt-3">
                                    <hr class="border-secondary">
                                    <h2 class="h6 mb-3">Recent Scan Reports</h2>
                                    <div id="noReportsMessage" class="alert alert-info">
                                        <i class="fas fa-info-circle me-2"></i>No AI scans have been performed yet. Click "Run Scan Now" to generate your first security analysis report.
                                    </div>
                                    <div class="table-responsive" style="display: none;">
                                        <table class="table table-hover table-sm">
                                            <thead>
                                                <tr>
                                                    <th scope="col">Date</th>
                                                    <th scope="col">Grade</th>
                                                    <th scope="col">Risk Level</th>
                                                    <th scope="col">Findings</th>
                                                    <th scope="col" class="text-end">Actions</th>
                                                </tr>
                                            </thead>
                                            <tbody id="reportsTableBody">
                                                <!-- Populated by JavaScript -->
                                            </tbody>
                                        </table>
                                    </div>
                                </div>
                            </div>

                            <!-- Log Analysis Statistics Section -->
                            <div class="card p-4 border border-info mt-4">
                                <div class="d-flex justify-content-between align-items-center mb-3">
                                    <h2 class="h6 fw-bold mb-0 text-xl">
                                        <i class="fas fa-chart-line me-2 text-info"></i>Log Analysis Statistics (Last 30 Days)
                                    </h2>
                                </div>

                                <?php if ($log_analysis_stats['total_analyses'] > 0): ?>
                                    <?php
                                    // Each tile opens the rows it is made of, so a total can be
                                    // checked rather than taken on trust. The numbers came from
                                    // SUM() over these same rows; showing them is the only way
                                    // "12 blocked attempts" answers "which twelve".
                                    $la_tiles = [
                                        'analyses' => ['label' => 'Total Analyses',   'value' => (int)($log_analysis_stats['total_analyses'] ?? 0),   'border' => 'primary',   'text' => 'primary'],
                                        'threats'  => ['label' => 'Active Threats',   'value' => (int)($log_analysis_stats['total_threats'] ?? 0),    'border' => 'danger',    'text' => 'danger'],
                                        'blocks'   => ['label' => 'Blocked Attempts', 'value' => (int)($log_analysis_stats['total_blocks'] ?? 0),     'border' => 'warning',   'text' => 'warning'],
                                        'auth'     => ['label' => 'Failed Auth',      'value' => (int)($log_analysis_stats['total_failed_auth'] ?? 0),'border' => 'secondary', 'text' => 'secondary'],
                                    ];
                                    ?>
                                    <div class="row">
                                        <?php foreach ($la_tiles as $key => $t): ?>
                                        <div class="col-md-3 mb-3">
                                            <div class="card border-<?= $t['border'] ?> la-tile" role="button" tabindex="0"
                                                 data-la-panel="la-panel-<?= $key ?>"
                                                 aria-expanded="false" aria-controls="la-panel-<?= $key ?>"
                                                 title="Show the records behind this number">
                                                <div class="card-body text-center p-3">
                                                    <h2 class="h6 text-muted mb-2 text-md"><?= htmlspecialchars($t['label']) ?></h2>
                                                    <h2 class="h3" class="text-<?= $t['text'] ?> mb-0"><?= number_format($t['value']) ?></h2>
                                                    <small class="text-muted la-tile-hint"><i class="fas fa-chevron-down me-1"></i>details</small>
                                                </div>
                                            </div>
                                        </div>
                                        <?php endforeach ?>
                                    </div>

                                    <?php
                                    $la_when = static fn(?string $d): string => $d ? date('M j, H:i', strtotime($d)) : '-';
                                    ?>

                                    <!-- Total Analyses -->
                                    <?php
                                    // Grouped by report, because the tile counts
                                    // COUNT(DISTINCT asr.id) - scans, not log files. Listing one
                                    // row per log file made the panel show six against a tile
                                    // reading two, which is worse than no detail at all: it
                                    // invites the reader to doubt whichever number they checked
                                    // second.
                                    $la_by_report = [];
                                    foreach ($log_analysis_rows as $r) {
                                        $rid = (int) $r['report_id'];
                                        if (!isset($la_by_report[$rid])) {
                                            $la_by_report[$rid] = [
                                                'when' => $r['created_at'], 'grade' => $r['overall_grade'],
                                                'logs' => [], 'lines' => 0, 'levels' => [],
                                                'blocked' => 0, 'failed_auth' => 0, 'anomaly' => 0.0,
                                            ];
                                        }
                                        $la_by_report[$rid]['logs'][] = $r['log_type'];
                                        $la_by_report[$rid]['lines'] += (int) $r['lines_analyzed'];
                                        if ($r['threat_level']) { $la_by_report[$rid]['levels'][] = $r['threat_level']; }
                                        // max, not sum: the same scan-level figure is written to
                                        // every log row, so adding them multiplies by the number
                                        // of logs read.
                                        $la_by_report[$rid]['blocked']     = max($la_by_report[$rid]['blocked'], (int) $r['blocked_attempts']);
                                        $la_by_report[$rid]['failed_auth'] = max($la_by_report[$rid]['failed_auth'], (int) $r['failed_auth_attempts']);
                                        $la_by_report[$rid]['anomaly']     = max($la_by_report[$rid]['anomaly'], (float) $r['anomaly_score']);
                                    }
                                    ?>
                                    <div class="la-panel" id="la-panel-analyses" hidden>
                                      <div class="table-responsive">
                                        <table class="table table-sm table-dark mb-0">
                                          <thead><tr><th scope="col">Scanned</th><th scope="col">Logs read</th><th scope="col" class="text-end">Lines</th><th scope="col">Threat level</th><th scope="col">Grade</th><th scope="col">Report</th></tr></thead>
                                          <tbody>
                                          <?php foreach ($la_by_report as $rid => $g): ?>
                                            <tr>
                                              <td><?= htmlspecialchars($la_when($g['when'])) ?></td>
                                              <td><code><?= htmlspecialchars(implode(', ', $g['logs'])) ?></code></td>
                                              <td class="text-end"><?= number_format($g['lines']) ?></td>
                                              <td><?= htmlspecialchars($g['levels'] ? implode('/', array_unique($g['levels'])) : '-') ?></td>
                                              <td><?= htmlspecialchars($g['grade'] ?: '-') ?></td>
                                              <td><a href="/ai_reports.php?report_id=<?= (int)$rid ?>">#<?= (int)$rid ?></a></td>
                                            </tr>
                                          <?php endforeach ?>
                                          </tbody>
                                        </table>
                                      </div>
                                      <small class="text-muted d-block mt-2">
                                        One row per scan. A scan reading three log files appears once here,
                                        and three times in the per-log figures above.
                                      </small>
                                    </div>

                                    <!-- Active Threats -->
                                    <div class="la-panel" id="la-panel-threats" hidden>
                                      <?php if ($log_threat_items): ?>
                                        <ul class="list-group list-group-flush">
                                          <?php foreach ($log_threat_items as $it): ?>
                                            <li class="list-group-item bg-transparent">
                                              <code><?= htmlspecialchars($it['value']) ?></code>
                                              <small class="text-muted ms-2">
                                                <?= htmlspecialchars($it['log_type']) ?> log,
                                                <?= htmlspecialchars($la_when($it['when'])) ?>,
                                                <a href="/ai_reports.php?report_id=<?= (int)$it['report_id'] ?>">report #<?= (int)$it['report_id'] ?></a>
                                              </small>
                                            </li>
                                          <?php endforeach ?>
                                        </ul>
                                      <?php else: ?>
                                        <div class="alert alert-success mb-0">
                                          <i class="fas fa-check-circle me-2"></i>
                                          No active threats were identified in any log sample in this window.
                                          The logs were read &mdash; <?= number_format(array_sum(array_column($log_analysis_rows, 'lines_analyzed'))) ?>
                                          lines across <?= count($log_analysis_rows) ?> file(s) &mdash; and nothing was flagged.
                                        </div>
                                      <?php endif ?>
                                    </div>

                                    <!-- Blocked Attempts -->
                                    <div class="la-panel" id="la-panel-blocks" hidden>
                                      <div class="table-responsive">
                                        <table class="table table-sm table-dark mb-0">
                                          <thead><tr><th scope="col">Scanned</th><th scope="col" class="text-end">Blocked</th><th scope="col">Logs read</th>
                                            <th scope="col" class="text-end">Lines</th><th scope="col">Threat level</th><th scope="col" class="text-end">Anomaly</th><th scope="col">Report</th></tr></thead>
                                          <tbody>
                                          <?php foreach ($la_by_report as $rid => $g): ?>
                                            <?php if ($g['blocked'] === 0) { continue; } ?>
                                            <tr>
                                              <td><?= htmlspecialchars($la_when($g['when'])) ?></td>
                                              <td class="text-end"><?= number_format($g['blocked']) ?></td>
                                              <td><code><?= htmlspecialchars(implode(', ', $g['logs'])) ?></code></td>
                                              <td class="text-end"><?= number_format($g['lines']) ?></td>
                                              <td><?= htmlspecialchars($g['levels'] ? implode('/', array_unique($g['levels'])) : '-') ?></td>
                                              <td class="text-end"><?= htmlspecialchars((string) round($g['anomaly'], 2)) ?></td>
                                              <td><a href="/ai_reports.php?report_id=<?= (int)$rid ?>">#<?= (int)$rid ?></a></td>
                                            </tr>
                                          <?php endforeach ?>
                                          </tbody>
                                        </table>
                                      </div>
                                      <small class="text-muted d-block mt-2">
                                        One row per scan, because the figure is the model's count for that scan as
                                        a whole &mdash; it is stored against each log file it read, not measured
                                        per log. Counted from the lines sent for analysis, not from the firewall's
                                        own counters.
                                      </small>
                                    </div>

                                    <!-- Failed Auth -->
                                    <div class="la-panel" id="la-panel-auth" hidden>
                                      <?php $authRows = array_filter($la_by_report, fn($g) => $g['failed_auth'] > 0); ?>
                                      <?php if ($authRows): ?>
                                        <div class="table-responsive">
                                          <table class="table table-sm table-dark mb-0">
                                            <thead><tr><th scope="col">Scanned</th><th scope="col" class="text-end">Failed</th><th scope="col">Logs read</th>
                                              <th scope="col" class="text-end">Lines</th><th scope="col">Threat level</th><th scope="col">Report</th></tr></thead>
                                            <tbody>
                                            <?php foreach ($authRows as $rid => $g): ?>
                                              <tr>
                                                <td><?= htmlspecialchars($la_when($g['when'])) ?></td>
                                                <td class="text-end"><?= number_format($g['failed_auth']) ?></td>
                                                <td><code><?= htmlspecialchars(implode(', ', $g['logs'])) ?></code></td>
                                                <td class="text-end"><?= number_format($g['lines']) ?></td>
                                                <td><?= htmlspecialchars($g['levels'] ? implode('/', array_unique($g['levels'])) : '-') ?></td>
                                                <td><a href="/ai_reports.php?report_id=<?= (int)$rid ?>">#<?= (int)$rid ?></a></td>
                                              </tr>
                                            <?php endforeach ?>
                                            </tbody>
                                          </table>
                                        </div>
                                      <?php else: ?>
                                        <div class="alert alert-success mb-0">
                                          <i class="fas fa-check-circle me-2"></i>No failed authentication attempts appeared in any log sample in this window.
                                        </div>
                                      <?php endif ?>
                                      <?php if ($log_ip_items): ?>
                                        <div class="mt-2">
                                          <strong class="small">Suspicious addresses seen</strong>
                                          <ul class="list-group list-group-flush">
                                            <?php foreach ($log_ip_items as $it): ?>
                                              <li class="list-group-item bg-transparent">
                                                <code><?= htmlspecialchars($it['value']) ?></code>
                                                <small class="text-muted ms-2"><?= htmlspecialchars($it['log_type']) ?> log, <?= htmlspecialchars($la_when($it['when'])) ?></small>
                                              </li>
                                            <?php endforeach ?>
                                          </ul>
                                        </div>
                                      <?php endif ?>
                                    </div>

                                    <div class="alert alert-dark border-secondary mb-0 mt-2">
                                        <small class="text-muted"><i class="fas fa-info-circle me-2"></i>Statistics based on AI scans performed in the last 30 days. Run AI security analysis to update these metrics.</small>
                                    </div>

                                    <script nonce="<?= htmlspecialchars(csp_nonce()) ?>">
                                    // One panel open at a time: four stacked tables is not "details",
                                    // it is the same wall of numbers further down the page. Keyboard
                                    // reachable because the tiles are controls now, not decoration.
                                    (function () {
                                      const tiles = document.querySelectorAll('.la-tile');
                                      const close = () => {
                                        document.querySelectorAll('.la-panel').forEach(p => p.hidden = true);
                                        tiles.forEach(t => { t.classList.remove('open'); t.setAttribute('aria-expanded', 'false'); });
                                      };
                                      const toggle = (tile) => {
                                        const panel = document.getElementById(tile.dataset.laPanel);
                                        if (!panel) { return; }
                                        const wasOpen = !panel.hidden;
                                        close();
                                        if (!wasOpen) {
                                          panel.hidden = false;
                                          tile.classList.add('open');
                                          tile.setAttribute('aria-expanded', 'true');
                                        }
                                      };
                                      tiles.forEach(tile => {
                                        tile.addEventListener('click', () => toggle(tile));
                                        tile.addEventListener('keydown', e => {
                                          if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); toggle(tile); }
                                        });
                                      });
                                    })();
                                    </script>
                                <?php else: ?>
                                    <div class="alert alert-info mb-0">
                                        <i class="fas fa-info-circle me-2"></i>No log analysis data available yet. Run an AI security scan to generate log analysis statistics.
                                    </div>
                                <?php endif; ?>
                            </div>

                        </div><!-- End AI Tab -->
                        
                        <!-- Network Tools Tab -->
                        <div class="tab-pane fade" id="network" role="tabpanel" aria-labelledby="network-tab">
                            
                            <!-- Network Diagnostic Tools -->
                            <div class="card p-3 border border-info mb-4 mw-100 overflow-x-auto">
                                <div class="d-flex justify-content-between align-items-center mb-3">
                                    <h2 class="h6 fw-bold mb-0 text-xl">
                                        <i class="fas fa-network-wired me-2 text-info"></i>Network Diagnostics
                                    </h2>
                                </div>

                                <div class="row">
                                    <!-- Ping Tool -->
                                    <div class="col-md-4 mb-3">
                                        <div class="card border-secondary">
                                            <div class="card-header">
                                                <i class="fas fa-wifi me-2"></i>Ping
                                            </div>
                                            <div class="card-body">
                                                <div class="mb-2">
                                                    <input type="text" class="form-control form-control-sm" id="pingTarget" aria-label="Ping target" placeholder="8.8.8.8 or google.com" value="8.8.8.8">
                                                </div>
                                                <div class="mb-2">
                                                    <input type="number" class="form-control form-control-sm" id="pingCount" value="4" min="1" max="10" aria-label="Packet count">
                                                    <small class="text-muted">Packet count</small>
                                                </div>
                                                <button class="btn btn-sm btn-primary w-100" data-fd-click="runPing">
                                                    <i class="fas fa-play me-1"></i>Run Ping
                                                </button>
                                            </div>
                                        </div>
                                    </div>

                                    <!-- Traceroute Tool -->
                                    <div class="col-md-4 mb-3">
                                        <div class="card border-secondary">
                                            <div class="card-header">
                                                <i class="fas fa-route me-2"></i>Traceroute
                                            </div>
                                            <div class="card-body">
                                                <div class="mb-2">
                                                    <input type="text" class="form-control form-control-sm" id="tracerouteTarget" aria-label="Traceroute target" placeholder="8.8.8.8 or google.com" value="8.8.8.8">
                                                </div>
                                                <div class="mb-2">
                                                    <input type="number" class="form-control form-control-sm" id="tracerouteMaxHops" value="30" min="1" max="50" aria-label="Max hops">
                                                    <small class="text-muted">Max hops</small>
                                                </div>
                                                <button class="btn btn-sm btn-success w-100" data-fd-click="runTraceroute">
                                                    <i class="fas fa-play me-1"></i>Run Traceroute
                                                </button>
                                            </div>
                                        </div>
                                    </div>

                                    <!-- DNS Lookup Tool -->
                                    <div class="col-md-4 mb-3">
                                        <div class="card border-secondary">
                                            <div class="card-header">
                                                <i class="fas fa-search me-2"></i>DNS Lookup
                                            </div>
                                            <div class="card-body">
                                                <div class="mb-2">
                                                    <input type="text" class="form-control form-control-sm" id="dnsTarget" aria-label="Name to look up" placeholder="google.com" value="google.com">
                                                </div>
                                                <div class="mb-2">
                                                    <select class="form-select form-select-sm" id="dnsType" aria-label="Record type">
                                                        <option value="A">A (IPv4)</option>
                                                        <option value="AAAA">AAAA (IPv6)</option>
                                                        <option value="MX">MX (Mail)</option>
                                                        <option value="TXT">TXT</option>
                                                        <option value="NS">NS</option>
                                                        <option value="ANY">ANY</option>
                                                    </select>
                                                </div>
                                                <button class="btn btn-sm btn-info w-100" data-fd-click="runDNSLookup">
                                                    <i class="fas fa-play me-1"></i>Run Lookup
                                                </button>
                                            </div>
                                        </div>
                                    </div>
                                </div>

                                <!-- Bandwidth Testing -->
                                <div class="card p-3 border border-warning mb-4 mw-100 overflow-x-auto">
                                    <div class="d-flex justify-content-between align-items-center mb-3">
                                        <h2 class="h6 fw-bold mb-0 text-xl">
                                            <i class="fas fa-tachometer-alt me-2 text-warning"></i>Bandwidth Testing
                                        </h2>
                                    </div>

                                    <div class="row">
                                        <div class="col-md-6 mb-3">
                                            <?php require_once __DIR__ . '/inc/speedtest.php'; ?>
                                            <?php if (can('firewall.manage') && speedtest_ookla_terms() !== null): ?>
                                            <!-- 3.109.0: selectable speed test sites for this firewall -->
                                            <div class="card border-secondary" id="st-sites-card" data-fw="<?php echo (int)$firewall['id']; ?>">
                                                <div class="card-header d-flex align-items-center gap-2">
                                                    <span><i class="fas fa-location-dot me-2" aria-hidden="true"></i>Test sites</span>
                                                    <button type="button" class="btn btn-sm btn-secondary ms-auto" id="st-find"><i class="fas fa-magnifying-glass me-1" aria-hidden="true"></i>Find sites</button>
                                                </div>
                                                <div class="card-body">
                                                    <p class="small text-muted mb-2">Tick the sites this firewall tests against; scheduled tests take turns through them. <strong>Run</strong> tests one site now. Choose large carrier sites for fast links.</p>
                                                    <div id="st-sites" class="small" aria-live="polite">Loading&hellip;</div>
                                                    <div id="st-status" class="small text-muted mt-2" aria-live="polite"></div>
                                                </div>
                                            </div>
                                            <script nonce="<?= htmlspecialchars(csp_nonce()) ?>">
                                            (function () {
                                                var card = document.getElementById('st-sites-card'), fid = card.dataset.fw, csrf = <?php echo json_encode(csrf_token()); ?>;
                                                var list = document.getElementById('st-sites'), status = document.getElementById('st-status'), findBtn = document.getElementById('st-find');
                                                var engine = 'ookla';
                                                function say(t) { status.textContent = t || ''; }
                                                function el(tag, attrs, kids) {
                                                    var e = document.createElement(tag);
                                                    Object.keys(attrs || {}).forEach(function (k) { if (k === 'text') { e.textContent = attrs[k]; } else if (k === 'on') { e.addEventListener('click', attrs[k]); } else { e.setAttribute(k, attrs[k]); } });
                                                    (kids || []).forEach(function (c) { if (c) { e.appendChild(c); } });
                                                    return e;
                                                }
                                                function post(data) {
                                                    var b = new FormData(); b.append('firewall_id', fid); b.append('csrf', csrf);
                                                    Object.keys(data).forEach(function (k) { [].concat(data[k]).forEach(function (v) { b.append(k, v); }); });
                                                    return fetch('/api/speedtest_servers.php', { method: 'POST', body: b, credentials: 'same-origin', headers: { Accept: 'application/json' } }).then(function (r) { return r.json(); });
                                                }
                                                function fmt(n) { return n >= 1000 ? (n / 1000).toFixed(2) + ' Gbps' : Math.round(n) + ' Mbps'; }
                                                function render(sites) {
                                                    list.replaceChildren();
                                                    if (!sites.length) { list.appendChild(el('p', { class: 'text-muted mb-0', text: 'No sites yet. Find sites lists the servers nearest this firewall (takes up to one check-in, about 2 minutes).' })); return; }
                                                    var table = el('table', { class: 'table table-sm align-middle mb-0' });
                                                    table.appendChild(el('thead', {}, [el('tr', {}, [el('th', { scope: 'col', text: 'Use' }), el('th', { scope: 'col', text: 'Site' }), el('th', { scope: 'col', text: 'Last result' }), el('th', { scope: 'col' })])]));
                                                    var tb = el('tbody');
                                                    sites.forEach(function (s) {
                                                        var box = el('input', { type: 'checkbox', class: 'form-check-input', 'aria-label': 'Test against ' + s.name + ', ' + s.location });
                                                        box.checked = !!s.selected; box.dataset.id = s.server_id;
                                                        box.addEventListener('change', saveSelection);
                                                        var last = s.last ? el('span', { text: '\u2193 ' + fmt(s.last.down) + ' \u2191 ' + fmt(s.last.up), title: 'Measured ' + s.last.at }) : el('span', { class: 'text-muted', text: 'not tested' });
                                                        var run = el('button', { type: 'button', class: 'btn btn-sm btn-outline-primary py-0', text: 'Run', title: 'Test against this site now' });
                                                        run.addEventListener('click', function () { runSite(s, run); });
                                                        tb.appendChild(el('tr', {}, [el('td', {}, [box]),
                                                            el('td', {}, [el('div', { class: 'fw-medium', text: s.name }), el('div', { class: 'text-muted', text: s.location + (s.country ? ', ' + s.country : '') + ' \u00b7 #' + s.server_id })]),
                                                            el('td', {}, [last]), el('td', { class: 'text-end' }, [run])]));
                                                    });
                                                    table.appendChild(tb);
                                                    list.appendChild(el('div', { class: 'table-responsive' }, [table]));
                                                    if (engine !== 'ookla') { say('This firewall uses the iperf3 engine. Choose Ookla in its settings (Edit) to test against these sites.'); }
                                                }
                                                function load() {
                                                    fetch('/api/speedtest_servers.php?firewall_id=' + fid, { credentials: 'same-origin', headers: { Accept: 'application/json' } })
                                                        .then(function (r) { return r.json(); })
                                                        .then(function (d) { if (!d.ok) { throw new Error(d.error || 'Could not load sites'); } engine = d.engine; render(d.sites); })
                                                        .catch(function (e) { list.textContent = e.message; });
                                                }
                                                function saveSelection() {
                                                    var ids = Array.prototype.map.call(list.querySelectorAll('input[type=checkbox]:checked'), function (b) { return b.dataset.id; });
                                                    post({ action: 'select', 'server_ids[]': ids }).then(function (d) {
                                                        if (!d.ok) { throw new Error(d.error || 'Not saved'); }
                                                        say(d.selected ? d.selected + ' site' + (d.selected === 1 ? '' : 's') + ' selected; scheduled tests take turns through them.' : 'No site selected: tests use the pinned or nearest server.');
                                                    }).catch(function (e) { say(e.message); });
                                                }
                                                function runSite(s, btn) {
                                                    btn.disabled = true; say('Queued a test against ' + s.name + '. It runs at the next check-in and takes about a minute.');
                                                    post({ action: 'run', server_id: s.server_id }).then(function (d) {
                                                        if (!d.ok) { throw new Error(d.error || 'Not queued'); }
                                                        var tries = 0;
                                                        (function wait() { setTimeout(function () { load(); if (++tries < 30) { wait(); } else { btn.disabled = false; } }, 15000); })();
                                                    }).catch(function (e) { btn.disabled = false; say(e.message); });
                                                }
                                                findBtn.addEventListener('click', function () {
                                                    findBtn.disabled = true; say('Asking the firewall for the servers nearest to it...');
                                                    post({ action: 'discover' }).then(function (d) {
                                                        if (!d.ok) { throw new Error(d.error || 'Could not ask the firewall'); }
                                                        var tries = 0;
                                                        (function poll() {
                                                            fetch('/api/speedtest_servers.php?firewall_id=' + fid + '&command_id=' + d.command_id, { credentials: 'same-origin', headers: { Accept: 'application/json' } })
                                                                .then(function (r) { return r.json(); })
                                                                .then(function (p) {
                                                                    if (!p.done) { if (++tries > 80) { throw new Error('The firewall has not answered yet; try again in a few minutes.'); } setTimeout(poll, 3000); return; }
                                                                    if (!p.ok) { throw new Error(p.error || 'No servers returned'); }
                                                                    findBtn.disabled = false; say(p.servers.length + ' nearby sites found.'); render(p.sites);
                                                                })
                                                                .catch(function (e) { findBtn.disabled = false; say(e.message); });
                                                        })();
                                                    }).catch(function (e) { findBtn.disabled = false; say(e.message); });
                                                });
                                                load();
                                            })();
                                            </script>
                                            <?php endif; ?>
                                        </div>
                                        
                                        <div class="col-md-6 mb-3">
                                            <div class="card border-secondary">
                                                <div class="card-header">
                                                    <i class="fas fa-chart-line me-2"></i>Test History
                                                </div>
                                                <div class="card-body">
                                                    <p class="small text-muted mb-2">Last 5 bandwidth tests:</p>
                                                    <div id="bandwidthHistory" class="small"
                                                        <i class="fas fa-spinner fa-spin me-2"></i>Loading...
                                                    </div>
                                                    <button class="btn btn-sm btn-outline-info mt-2 w-100" data-fd-click="loadBandwidthHistory">
                                                        <i class="fas fa-refresh me-1"></i>Refresh
                                                    </button>
                                                </div>
                                            </div>
                                        </div>
                                    </div>
                                </div>

                                <!-- Results Terminal -->
                                <div class="card border-secondary mt-3">
                                    <div class="card-header d-flex justify-content-between align-items-center">
                                        <span><i class="fas fa-terminal me-2"></i>Output</span>
                                        <button class="btn btn-sm btn-outline-light" data-fd-click="clearDiagnosticOutput">
                                            <i class="fas fa-trash me-1"></i>Clear
                                        </button>
                                    </div>
                                    <div class="card-body p-0">
                                        <pre id="diagnosticOutput" class="fd-terminal"></pre>
                                    </div>
                                </div>
                            </div>
                        
                    </div><!-- End Network Tools Tab -->
                        
                    <!-- VPN, Security and Alerts tabs -->
                    <?php if (can('vpn.view')): ?>
                    <div class="tab-pane fade" id="vpn" role="tabpanel" aria-labelledby="vpn-tab">
                        <div class="p-3">
                        <?php require_once __DIR__ . '/inc/vpn/firewall_panel.php'; vpn_firewall_panel($firewall); ?>
                        </div>
                    </div>
                    <?php endif; ?>
                    <div class="tab-pane fade" id="security" role="tabpanel" aria-labelledby="security-tab">
                    
                        <!-- SSH Key Management Section -->
                        <div class="card p-3 border border-success mb-3">
                            <div class="d-flex justify-content-between align-items-center mb-2">
                                <h2 class="h6 fw-bold mb-0 text-lg">
                                    <i class="fas fa-key me-2 text-success"></i>SSH Keys
                                </h2>
                                <button type="button" class="btn btn-success btn-sm" data-fd-click="regenerateSSHKeys" title="Generate new SSH key pair">
                                    <i class="fas fa-sync me-1"></i>Regenerate
                                </button>
                            </div>
                            
                            <!-- SSH Keys List -->
                            <div id="sshKeysList" class="mt-2">
                                <p class="text-muted small">Loading SSH keys...</p>
                            </div>
                        </div>
                        
                        <!-- Security Status -->
                        <?php
                        // Computed from this firewall's own configuration and recorded
                        // agent state. This panel was previously hardcoded: every
                        // firewall showed "SSH Access - Enabled - Port 22" with a green
                        // tick regardless of whether SSH was exposed, disabled, or open
                        // to the internet.
                        $posture   = firewall_security_posture((int)$firewall['id']);
                        $sshP      = $posture['ssh'];
                        $apiP      = $posture['api'];
                        $freshP    = $posture['freshness'];
                        $sshIcon   = ['ok' => 'check-circle', 'warning' => 'triangle-exclamation',
                                      'critical' => 'circle-exclamation'][$sshP['severity']] ?? 'circle-question';
                        $apiIcon   = ['ok' => 'check-circle', 'warning' => 'triangle-exclamation',
                                      'critical' => 'circle-exclamation'][$apiP['severity']] ?? 'circle-question';
                        ?>
                        <div class="card p-3 border border-warning mb-3">
                            <h2 class="h6 fw-bold mb-2 text-lg">
                                <i class="fas fa-shield-alt me-2 text-warning"></i>Security Status
                            </h2>

                            <?php if (!$freshP['ok'] || $freshP['stale']): ?>
                            <div class="alert alert-<?php echo $freshP['ok'] ? 'warning' : 'secondary'; ?> py-2 px-3 small mb-2">
                                <i class="fas fa-clock me-1"></i><?php echo htmlspecialchars($freshP['message']); ?>
                            </div>
                            <?php endif; ?>

                            <div class="row g-2">
                                <div class="col-md-6">
                                    <div class="card border-<?php echo posture_badge_class($sshP['severity']); ?>">
                                        <div class="card-body p-2">
                                            <small class="d-block">SSH Access</small>
                                            <span class="text-<?php echo posture_badge_class($sshP['severity']); ?> small">
                                                <i class="fas fa-<?php echo $sshIcon; ?> me-1"></i>
                                                <?php
                                                echo htmlspecialchars(match ($sshP['exposure']) {
                                                    'wan_open'       => 'Exposed to the internet',
                                                    'wan_restricted' => 'WAN, source-restricted',
                                                    'lan_only'       => 'Not reachable from WAN',
                                                    'none'           => 'Service disabled',
                                                    default          => 'Unknown',
                                                });
                                                ?>
                                            </span>
                                            <small class="text-muted d-block text-xs">
                                                <?php echo htmlspecialchars($sshP['summary']); ?>
                                            </small>
                                            <?php if (!empty($sshP['sources'])): ?>
                                                <small class="text-muted d-block text-xs">
                                                    Permitted: <?php echo htmlspecialchars(implode(', ', $sshP['sources'])); ?>
                                                </small>
                                            <?php endif; ?>
                                            <?php if ($sshP['service'] === 'enabled'): ?>
                                                <small class="d-block mt-1 text-xs">
                                                    <span class="text-muted">root login</span>
                                                    <span class="text-<?php echo $sshP['root_login'] ? 'warning' : 'muted'; ?>">
                                                        <?php echo $sshP['root_login'] ? 'permitted' : 'denied'; ?></span>
                                                    <span class="text-muted ms-2">password auth</span>
                                                    <span class="text-<?php echo $sshP['password_auth'] ? 'warning' : 'muted'; ?>">
                                                        <?php echo $sshP['password_auth'] ? 'permitted' : 'keys only'; ?></span>
                                                </small>
                                            <?php endif; ?>
                                        </div>
                                    </div>
                                </div>
                                <div class="col-md-6">
                                    <div class="card border-<?php echo posture_badge_class($apiP['severity']); ?>">
                                        <div class="card-body p-2">
                                            <small class="d-block">Agent Authentication</small>
                                            <span class="text-<?php echo posture_badge_class($apiP['severity']); ?> small">
                                                <i class="fas fa-<?php echo $apiIcon; ?> me-1"></i>
                                                <?php echo htmlspecialchars($apiP['summary']); ?>
                                            </span>
                                            <small class="text-muted d-block text-xs">
                                                <?php echo htmlspecialchars($apiP['detail']); ?>
                                            </small>
                                            <?php if (!empty($apiP['skew']) && abs((int)$apiP['skew']) > 60): ?>
                                                <small class="text-warning d-block text-xs">
                                                    Clock skew <?php echo (int)$apiP['skew']; ?>s
                                                </small>
                                            <?php endif; ?>
                                        </div>
                                    </div>
                                </div>
                            </div>

                            <?php if (!empty($sshP['rules'])): ?>
                            <div class="mt-2">
                                <small class="text-muted d-block mb-1">WAN rules permitting SSH</small>
                                <table class="table table-sm mb-0 text-xs">
                                    <tbody>
                                    <?php foreach ($sshP['rules'] as $r): ?>
                                        <tr>
                                            <td class="text-muted"><?php echo htmlspecialchars($r['interface']); ?></td>
                                            <td>port <?php echo htmlspecialchars($r['port']); ?></td>
                                            <td class="<?php echo $r['source'] === 'any' ? 'text-danger fw-bold' : ''; ?>">
                                                from <?php echo htmlspecialchars($r['source']); ?>
                                            </td>
                                            <td class="text-muted"><?php echo htmlspecialchars($r['description']); ?></td>
                                        </tr>
                                    <?php endforeach; ?>
                                    </tbody>
                                </table>
                            </div>
                            <?php endif; ?>
                        </div>

                        <?php
                        // Vulnerable packages from the agent's pkg audit (secmon.firewall_cve, agent 1.9.4).
                        require_once __DIR__ . '/inc/firewall_vulns.php';
                        try {
                            echo vulns_panel_html($firewall);
                        } catch (Throwable $e) {
                            error_log('firewall_details: vulnerable packages for firewall ' . (int)$firewall['id'] . ': ' . $e->getMessage());
                        }
                        ?>
                    </div><!-- End Security Tab -->
                    
                        <!-- Alerts Tab -->
                        <?php
                        // Which conditions this firewall may raise, and for which
                        // objects. Below firewalls.alerts_enabled there was nothing
                        // between "every alert" and "none", so a single tunnel that
                        // is down by design could only be silenced by muting the
                        // firewall - taking everything that mattered with it.
                        $ap_catalogue = alert_policy_catalogue();
                        $ap_rows = [];
                        foreach (alert_policy_for_firewall($id) as $r) {
                            $ap_rows[$r['alert_type'] . '|' . (int)$r['firewall_id'] . '|' . $r['object_key']] = $r;
                        }
                        $ap_state = function (string $type, string $obj = '') use ($ap_rows, $id): array {
                            foreach ([
                                [$id, $obj],
                                [$id, ''],
                                [0, ''],
                            ] as [$fw, $o]) {
                                if ($obj === '' && $o !== '') { continue; }
                                $k = "{$type}|{$fw}|{$o}";
                                if (isset($ap_rows[$k])) {
                                    return [
                                        'set'     => ((int)$ap_rows[$k]['firewall_id'] === $id && $ap_rows[$k]['object_key'] === $obj),
                                        'enabled' => (int)$ap_rows[$k]['enabled'] === 1,
                                        'threshold' => $ap_rows[$k]['threshold'],
                                        'note'    => $ap_rows[$k]['note'],
                                        'from'    => (int)$ap_rows[$k]['firewall_id'] === 0 ? 'all firewalls' : 'this firewall',
                                    ];
                                }
                            }
                            return ['set' => false, 'enabled' => true, 'threshold' => null, 'note' => null, 'from' => 'default'];
                        };
                        ?>
                        <div class="tab-pane fade" id="alertpolicy" role="tabpanel">
                          <div class="card mb-3">
                            <div class="card-body">
                              <h2 class="h5 card-title mb-1"><i class="fas fa-bell me-2"></i>Alert policy</h2>
                              <p class="text-muted small mb-3">
                                Conditions this firewall may raise. Unset means inherited &mdash; nothing here
                                turns an alert on that was not already on, it only takes alerting away.
                                <?php if ((int)($firewall['alerts_enabled'] ?? 1) !== 1): ?>
                                  <br><span class="text-warning"><i class="fas fa-exclamation-triangle me-1"></i>
                                  Alerts are switched off for this firewall entirely, so none of the below applies.</span>
                                <?php endif ?>
                              </p>

                              <form method="POST" id="alertPolicyForm">
                                <input type="hidden" name="csrf_token" value="<?= htmlspecialchars(csrf_token()) ?>">
                                <input type="hidden" name="save_alert_policy" value="1">
                                <table class="table table-sm align-middle">
                                  <thead>
                                    <tr>
                                      <th scope="col" class="fd-col-34">Condition</th>
                                      <th scope="col" class="fd-col-16">State</th>
                                      <th scope="col" class="fd-col-16">Threshold</th>
                                      <th scope="col">Applies to</th>
                                    </tr>
                                  </thead>
                                  <tbody>
                                  <?php foreach ($ap_catalogue as $type => $meta):
                                      $st = $ap_state($type);
                                      $optIn = alert_policy_is_opt_in($type);
                                  ?>
                                    <tr>
                                      <td>
                                        <strong><?= htmlspecialchars($meta['label']) ?></strong>
                                        <div class="text-muted small"><code><?= htmlspecialchars($type) ?></code>
                                          <?php if ($optIn): ?>
                                            <span class="badge bg-secondary ms-1" title="Silent until you set a threshold: there is no defensible global default">opt-in</span>
                                          <?php endif ?>
                                        </div>
                                      </td>
                                      <td>
                                        <select name="policy[<?= htmlspecialchars($type) ?>][state]" class="form-select form-select-sm" aria-label="<?= htmlspecialchars($meta['label']) ?>: alerting">
                                          <option value="inherit" <?= $st['set'] ? '' : 'selected' ?>>Inherit<?= $st['set'] ? '' : ' (' . ($st['enabled'] ? 'alerting' : 'muted') . ', ' . htmlspecialchars($st['from']) . ')' ?></option>
                                          <option value="on"  <?= ($st['set'] && $st['enabled']) ? 'selected' : '' ?>>Alert</option>
                                          <option value="off" <?= ($st['set'] && !$st['enabled']) ? 'selected' : '' ?>>Muted</option>
                                        </select>
                                      </td>
                                      <td>
                                        <?php if ($meta['threshold']): ?>
                                          <div class="input-group input-group-sm">
                                            <input type="text" class="form-control"
                                                   name="policy[<?= htmlspecialchars($type) ?>][threshold]"
                                                   aria-label="<?= htmlspecialchars($meta['label']) ?>: threshold (<?= htmlspecialchars($meta['threshold']) ?>)"
                                                   value="<?= htmlspecialchars((string)($st['set'] ? $st['threshold'] : '')) ?>"
                                                   placeholder="<?= $optIn ? 'required' : 'inherit' ?>">
                                            <span class="input-group-text"><?= htmlspecialchars($meta['threshold']) ?></span>
                                          </div>
                                        <?php else: ?>
                                          <span class="text-muted small">&mdash;</span>
                                        <?php endif ?>
                                      </td>
                                      <td>
                                        <?php $objs = $meta['scope'] === 'object' ? alert_policy_objects($type, $id) : []; ?>
                                        <?php if ($meta['scope'] !== 'object'): ?>
                                          <span class="text-muted small">the firewall</span>
                                        <?php elseif (!$objs): ?>
                                          <span class="text-muted small">no objects reported yet</span>
                                        <?php else: ?>
                                          <div class="d-flex flex-wrap gap-2">
                                          <?php foreach ($objs as $o):
                                              $ost = $ap_state($type, $o['k']); ?>
                                            <label class="border rounded px-2 py-1 small d-inline-flex align-items-center gap-1"
                                                   title="Mute this one only">
                                              <input type="checkbox"
                                                     name="policy[<?= htmlspecialchars($type) ?>][mute][]"
                                                     value="<?= htmlspecialchars($o['k']) ?>"
                                                     <?= ($ost['set'] && !$ost['enabled']) ? 'checked' : '' ?>>
                                              <span><?= htmlspecialchars($o['label']) ?></span>
                                            </label>
                                          <?php endforeach ?>
                                          </div>
                                          <div class="text-muted small mt-1">Ticked = muted for that object only.</div>
                                        <?php endif ?>
                                      </td>
                                    </tr>
                                  <?php endforeach ?>
                                  </tbody>
                                </table>
                                <button type="submit" class="btn btn-primary btn-sm">
                                  <i class="fas fa-save me-2"></i>Save alert policy
                                </button>
                              </form>
                            </div>
                          </div>
                        </div>

                    </div><!-- End Tab Content -->

<script nonce="<?= htmlspecialchars(csp_nonce()) ?>">
const firewallId = <?php echo $firewall['id']; ?>;
const csrfToken = '<?php echo csrf_token(); ?>';

// Backup Management Functions

// AI Scanning Functions

// Network Diagnostic Tools Functions
function addDiagnosticOutput(text, type = 'info') {
    const terminal = document.getElementById('diagnosticOutput');
    const timestamp = new Date().toLocaleTimeString();
    const tone = type === 'error' ? 'danger' : type === 'success' ? 'success' : 'info';
    terminal.innerHTML += `<span class="fd-tone-info">[${timestamp}]</span> <span class="fd-tone-${tone}">${escapeHtml(text)}</span>\n`;
    terminal.scrollTop = terminal.scrollHeight;
}

function clearDiagnosticOutput() {
    document.getElementById('diagnosticOutput').innerHTML = '';
    addDiagnosticOutput('Terminal cleared', 'info');
}

function runDiagnostic(tool, params) {
    // Clear previous output and show loading indicator
    clearDiagnosticOutput();
    
    // Create loading animation
    const loadingHtml = `
        <div class="text-center fd-loading">
            <div class="spinner-border text-primary spinner-lg" role="status">
                <span class="visually-hidden">Loading...</span>
            </div>
            <div class="mt-3 fd-tone-info fd-loading-text">
                <i class="fas fa-sync-alt fa-spin me-2"></i>Test running, please wait...
            </div>
            <div class="mt-2 fd-tone-muted text-xs">
                Executing ${tool} on firewall
            </div>
        </div>
    `;
    
    const outputEl = document.getElementById('diagnosticOutput');
    const originalContent = outputEl.innerHTML;
    outputEl.innerHTML = loadingHtml;
    outputEl.style.textAlign = 'center';
    
    fetch('/api/run_diagnostic.php', {
        method: 'POST',
        headers: {'Content-Type': 'application/json'},
        body: JSON.stringify({
            firewall_id: firewallId,
            tool: tool,
            params: params,
            csrf: csrfToken
        })
    })
    .then(response => response.json())
    .then(data => {
        // Reset text alignment and clear loading
        outputEl.style.textAlign = 'left';
        outputEl.innerHTML = '';
        
        if (data.success) {
            addDiagnosticOutput(`✓ ${tool.toUpperCase()} completed successfully\n`, 'success');
            addDiagnosticOutput(`${data.output}`, 'info');
        } else {
            addDiagnosticOutput(`✗ Error: ${data.error}`, 'error');
        }
    })
    .catch(error => {
        outputEl.style.textAlign = 'left';
        outputEl.innerHTML = '';
        addDiagnosticOutput(`✗ Connection Error: ${error}`, 'error');
    });
}

function runPing() {
    const target = document.getElementById('pingTarget').value;
    const count = document.getElementById('pingCount').value;
    if (!target) {
        addDiagnosticOutput('Please enter a target', 'error');
        return;
    }
    runDiagnostic('ping', {target, count});
}

function runTraceroute() {
    const target = document.getElementById('tracerouteTarget').value;
    const maxHops = document.getElementById('tracerouteMaxHops').value;
    if (!target) {
        addDiagnosticOutput('Please enter a target', 'error');
        return;
    }
    runDiagnostic('traceroute', {target, maxHops});
}

function runDNSLookup() {
    const target = document.getElementById('dnsTarget').value;
    const type = document.getElementById('dnsType').value;
    if (!target) {
        addDiagnosticOutput('Please enter a domain', 'error');
        return;
    }
    runDiagnostic('dns', {target, type});
}

// Bandwidth Testing Functions
function runBandwidthTest() {
    addDiagnosticOutput('Starting bandwidth test...', 'info');
    addDiagnosticOutput('This may take 30-60 seconds depending on connection speed', 'info');
    
    const outputEl = document.getElementById('diagnosticOutput');
    
    // Show loading animation
    const loadingHtml = `
        <div class="text-center fd-loading">
            <div class="spinner-border text-warning spinner-lg" role="status">
                <span class="visually-hidden">Testing...</span>
            </div>
            <div class="mt-3 fd-tone-warning fd-loading-text">
                <i class="fas fa-tachometer-alt me-2"></i>Running speed test from firewall...
            </div>
        </div>
    `;
    outputEl.style.textAlign = 'center';
    outputEl.innerHTML = loadingHtml;
    
    fetch('/api/run_bandwidth_test.php', {
        method: 'POST',
        headers: {
            'Content-Type': 'application/x-www-form-urlencoded',
        },
        body: `firewall_id=${firewallId}&csrf_token=${csrfToken}`
    })
    .then(response => response.json())
    .then(data => {
        outputEl.style.textAlign = 'left';
        outputEl.innerHTML = '';
        
        if (data.success) {
            addDiagnosticOutput('✓ Bandwidth test queued successfully', 'success');
            addDiagnosticOutput('Test ID: ' + data.test_id, 'info');
            addDiagnosticOutput('The test is running on the firewall. Results will appear in the command log.', 'info');
            
            // Refresh bandwidth history after a delay
            setTimeout(() => {
                loadBandwidthHistory();
            }, 5000);
        } else {
            addDiagnosticOutput('✗ Error: ' + data.error, 'error');
        }
    })
    .catch(error => {
        outputEl.style.textAlign = 'left';
        outputEl.innerHTML = '';
        addDiagnosticOutput('✗ Connection Error: ' + error, 'error');
    });
}

function loadBandwidthHistory() {
    const historyEl = document.getElementById('bandwidthHistory');
    historyEl.innerHTML = '<i class="fas fa-spinner fa-spin me-2"></i>Loading...';
    
    fetch(`/api/get_bandwidth_history.php?firewall_id=${firewallId}`)
        .then(response => response.json())
        .then(data => {
            if (data.success && data.tests.length > 0) {
                let html = '';
                data.tests.forEach(test => {
                    const status = test.test_status;
                    const icon = status === 'completed' ? '✓' : status === 'failed' ? '✗' : '⏳';
                    const tone = status === 'completed' ? 'success' : status === 'failed' ? 'danger' : 'warning';
                    
                    if (status === 'completed') {
                        const downloadFormatted = formatSpeed(test.download_speed);
                        const uploadFormatted = formatSpeed(test.upload_speed);
                        html += `<div class="fd-history-row fd-tone-${tone}">
                            ${icon} ${test.tested_at}: ${downloadFormatted}/${uploadFormatted}
                        </div>`;
                    } else {
                        html += `<div class="fd-history-row fd-tone-${tone}">
                            ${icon} ${test.tested_at}: ${status}
                        </div>`;
                    }
                });
                historyEl.innerHTML = html;
            } else {
                historyEl.innerHTML = '<span class="text-muted">No tests found</span>';
            }
        })
        .catch(error => {
            historyEl.innerHTML = '<span class="text-danger">Error loading history</span>';
        });
}

function loadAISettings() {
    console.log('loadAISettings() called for firewall:', firewallId);
    fetch(`/api/get_ai_settings.php?firewall_id=${firewallId}`)
        .then(response => response.json())
        .then(data => {
            console.log('AI settings response:', data);
            if (data.success) {
                document.getElementById('autoScanEnabled').checked = data.settings.auto_scan_enabled;
                document.getElementById('scanFrequency').value = data.settings.scan_frequency || 'weekly';
                document.getElementById('preferredProvider').value = data.settings.preferred_provider || '';
                
                if (data.settings.last_scan_at) {
                    document.getElementById('lastScanDate').textContent = new Date(data.settings.last_scan_at).toLocaleString();
                } else {
                    document.getElementById('lastScanDate').textContent = 'Never';
                }
                
                if (data.settings.next_scan_at) {
                    document.getElementById('nextScanDate').textContent = new Date(data.settings.next_scan_at).toLocaleString();
                } else {
                    document.getElementById('nextScanDate').textContent = 'Not scheduled';
                }
                
                loadRecentReports();
            }
        })
        .catch(error => console.error('Error loading AI settings:', error));
}

function saveAISettings() {
    const settings = {
        firewall_id: firewallId,
        auto_scan_enabled: document.getElementById('autoScanEnabled').checked,
        scan_frequency: document.getElementById('scanFrequency').value,
        preferred_provider: document.getElementById('preferredProvider').value,
        csrf: csrfToken
    };
    
    fetch('/api/save_ai_settings.php', {
        method: 'POST',
        headers: {'Content-Type': 'application/json'},
        body: JSON.stringify(settings)
    })
    .then(response => response.json())
    .then(data => {
        if (data.success) {
            showToast('AI settings saved successfully', 'success');
            loadAISettings(); // Reload to get updated next_scan_at
        } else {
            showToast('Error saving AI settings: ' + (data.error || 'Unknown error'), 'danger');
        }
    })
    .catch(error => {
        console.error('Error saving AI settings:', error);
        showToast('Error saving AI settings', 'danger');
    });
}

async function runManualScan() {
    if (!(await opnmgrConfirm('Run AI security analysis now?\n\nThis will:\n• Scan firewall configuration\n• Analyze firewall logs\n• Generate comprehensive security report\n\nThis may take 30-60 seconds.'))) {
        return;
    }

    const preferredProvider = document.getElementById('preferredProvider').value;

    document.getElementById('scanStatus').style.display = 'block';
    document.getElementById('scanStatusText').textContent = 'Initializing scan...';

    fetch('/api/ai_scan.php', {
        method: 'POST',
        headers: {'Content-Type': 'application/json'},
        body: JSON.stringify({
            firewall_id: firewallId,
            scan_type: 'config_with_logs',
            provider: preferredProvider || null,
            csrf: csrfToken
        })
    })
    .then(response => response.json())
    .then(data => {
        document.getElementById('scanStatus').style.display = 'none';
        
        if (data.success) {
            showToast('AI scan completed successfully!', 'success');
            loadAISettings();
            loadRecentReports();
            
            // Navigate in place. A scan finishing is not a reason to take over a
            // second tab, and a popup blocker silently swallowing window.open
            // made a completed scan look like it had gone nowhere.
            if (data.report_id) {
                window.location.href = `/ai_reports.php?report_id=${data.report_id}`;
            }
        } else {
            showToast('Error running AI scan: ' + (data.error || 'Unknown error'), 'danger');
        }
    })
    .catch(error => {
        document.getElementById('scanStatus').style.display = 'none';
        console.error('Error running AI scan:', error);
        showToast('Error running AI scan', 'danger');
    });
}

function loadRecentReports() {
    const timestamp = new Date().getTime();
    fetch(`/api/get_ai_reports.php?firewall_id=${firewallId}&limit=5&_=${timestamp}`, {
        cache: 'no-cache',
        headers: {
            'Cache-Control': 'no-cache, no-store, must-revalidate',
            'Pragma': 'no-cache',
            'Expires': '0'
        }
    })
        .then(response => response.json())
        .then(data => {
            if (data.success && data.reports && data.reports.length > 0) {
                document.getElementById('noReportsMessage').style.display = 'none';
                document.querySelector('#recentReports .table-responsive').style.display = 'block';
                const tbody = document.getElementById('reportsTableBody');
                tbody.innerHTML = '';
                
                data.reports.forEach(report => {
                    const row = document.createElement('tr');
                    const date = new Date(report.created_at);
                    
                    const gradeClass = report.overall_grade && report.overall_grade.startsWith('A') ? 'success' : 
                                     report.overall_grade && report.overall_grade.startsWith('B') ? 'primary' :
                                     report.overall_grade && report.overall_grade.startsWith('C') ? 'warning' : 'danger';
                    
                    const riskClass = report.risk_level === 'low' ? 'success' :
                                    report.risk_level === 'medium' ? 'warning' :
                                    report.risk_level === 'high' ? 'danger' : 'danger';
                    
                    row.innerHTML = `
                        <td>${date.toLocaleDateString()} ${date.toLocaleTimeString()}</td>
                        <td><span class="badge bg-${gradeClass}">${report.overall_grade || 'N/A'}</span></td>
                        <td><span class="badge bg-${riskClass}">${report.risk_level || 'unknown'}</span></td>
                        <td>${report.finding_count || 0} findings</td>
                        <td class="text-end">
                            <a href="/ai_reports.php?report_id=${report.id}" class="btn btn-sm btn-outline-primary">
                                <i class="fas fa-eye"></i> View
                            </a>
                            <button data-fd-click="deleteReport" data-id="${parseInt(report.id, 10)}" class="btn btn-sm btn-outline-danger ms-1">
                                <i class="fas fa-trash"></i> Delete
                            </button>
                        </td>
                    `;
                    tbody.appendChild(row);
                });
            } else {
                document.getElementById('noReportsMessage').style.display = 'block';
                document.querySelector('#recentReports .table-responsive').style.display = 'none';
            }
        })
        .catch(error => {
            console.error('Error loading recent reports:', error);
            document.getElementById('noReportsMessage').style.display = 'block';
            document.querySelector('#recentReports .table-responsive').style.display = 'none';
        });
}

async function deleteReport(reportId, event) {
    if (!(await opnmgrConfirm('Are you sure you want to delete this AI scan report? This action cannot be undone.'))) {
        return;
    }

    const formData = new FormData();
    formData.append('report_id', reportId);
    formData.append('csrf', csrfToken);

    fetch('/api/delete_ai_report.php', {
        method: 'POST',
        body: formData
    })
    .then(response => response.json())
    .then(data => {
        if (data.success) {
            // Reload and stay on AI tab by adding hash
            window.location.hash = 'ai-tab';
            window.location.reload(true);
        } else {
            showToast('Error deleting report: ' + (data.error || 'Unknown error'), 'danger');
        }
    })
    .catch(error => {
        console.error('Error deleting report:', error);
        showToast('Error deleting report', 'danger');
    });
}

function showToast(message, type = 'info') {
    // Simple toast notification
    const toast = document.createElement('div');
    toast.className = `alert alert-${type} position-fixed top-0 end-0 m-3`;
    toast.setAttribute('role', type === 'danger' ? 'alert' : 'status');
    toast.style.zIndex = '9999';
    toast.innerHTML = message;
    document.body.appendChild(toast);

    setTimeout(() => toast.remove(), 3000);
}

function loadBackups() {
    console.log('loadBackups() called for firewall:', firewallId);
    fetch(`/api/get_backups.php?firewall_id=${firewallId}`)
        .then(response => response.json())
        .then(data => {
            console.log('Backups response:', data);
            const loadingEl = document.getElementById('backupsLoading');
            const containerEl = document.getElementById('backupsContainer');
            console.log('backupsLoading element:', loadingEl);
            console.log('backupsContainer element:', containerEl);
            if (loadingEl) loadingEl.style.display = 'none';
            if (containerEl) containerEl.style.display = 'block';
            
            if (data.success && data.backups && data.backups.length > 0) {
                console.log('Processing', data.backups.length, 'backups');
                const tbody = document.getElementById('backupsTableBody');
                tbody.innerHTML = '';
                
                data.backups.forEach(backup => {
                    const row = document.createElement('tr');
                    const date = new Date(backup.created_at);
                    const formattedDate = date.toLocaleString();
                    const fileSize = formatFileSize(backup.file_size);
                    
                    row.innerHTML = `
                        <td>${formattedDate}</td>
                        <td><span class="badge bg-info">${backup.backup_type || 'manual'}</span></td>
                        <td>${fileSize}</td>
                        <td class="small">${backup.description || 'N/A'}</td>
                        <td class="text-end">
                            <button class="btn btn-sm btn-primary me-1" data-fd-click="downloadBackup" data-id="${parseInt(backup.id, 10)}" title="Download">
                                <i class="fas fa-download"></i>
                            </button>
                            <button class="btn btn-sm btn-warning me-1" data-fd-click="restoreBackup" data-id="${parseInt(backup.id, 10)}" title="Restore">
                                <i class="fas fa-undo"></i>
                            </button>
                            <button class="btn btn-sm btn-danger" data-fd-click="deleteBackup" data-id="${parseInt(backup.id, 10)}" title="Delete">
                                <i class="fas fa-trash"></i>
                            </button>
                        </td>
                    `;
                    tbody.appendChild(row);
                });
            } else {
                document.getElementById('noBackups').style.display = 'block';
            }
        })
        .catch(error => {
            console.error('Error loading backups:', error);
            document.getElementById('backupsLoading').innerHTML = '<p class="text-danger">Error loading backups. Please refresh the page.</p>';
        });
}

function formatFileSize(bytes) {
    if (!bytes || bytes === 0) return 'N/A';
    const units = ['B', 'KB', 'MB', 'GB'];
    let size = parseInt(bytes);
    let unitIndex = 0;
    while (size >= 1024 && unitIndex < units.length - 1) {
        size /= 1024;
        unitIndex++;
    }
    return size.toFixed(1) + ' ' + units[unitIndex];
}

function formatSpeed(mbps) {
    const speed = parseFloat(mbps);
    if (speed >= 1000) {
        const gbps = speed / 1000;
        return gbps.toFixed(1) + ' Gbps';
    } else {
        return Math.round(speed) + ' Mbps';
    }
}

async function createBackup() {
    // The click event, captured before the confirmation dialog (window.event is gone after an await).
    const event = window.event;
    if (!(await opnmgrConfirm('Create a new backup of this firewall\'s configuration?'))) {
        return;
    }
    
    const btn = event.target;
    const originalText = btn.innerHTML;
    btn.disabled = true;
    btn.innerHTML = '<i class="fas fa-spinner fa-spin me-1"></i>Creating...';
    
    fetch('/api/create_backup.php', {
        method: 'POST',
        headers: {
            'Content-Type': 'application/json'
        },
        body: JSON.stringify({
            firewall_id: firewallId,
            csrf: csrfToken
        })
    })
    .then(response => response.json())
    .then(data => {
        btn.disabled = false;
        btn.innerHTML = originalText;
        
        if (data.success) {
            alert('Backup created successfully!');
                loadBackups();
        } else {
            alert('Error creating backup: ' + (data.message || data.error || 'Unknown error'));
        }
    })
    .catch(error => {
        btn.disabled = false;
        btn.innerHTML = originalText;
        alert('Error creating backup: ' + error.message);
    });
}

function downloadBackup(backupId) {
    window.location.href = `/api/download_backup.php?id=${backupId}`;
}

async function restoreBackup(backupId) {
    if (!(await opnmgrConfirm('WARNING: This will restore the firewall configuration to this backup.\n\nThe firewall will reload and you may lose connectivity temporarily.\n\nAre you sure you want to continue?'))) {
        return;
    }
    
    fetch('/api/restore_backup.php', {
        method: 'POST',
        headers: {
            'Content-Type': 'application/json'
        },
        body: JSON.stringify({
            backup_id: backupId,
            csrf: csrfToken
        })
    })
    .then(response => response.json())
    .then(data => {
        if (data.success) {
            alert('Restore command queued successfully!\n\nThe firewall will restore the configuration and reload. This may take a few minutes.');
        } else {
            alert('Error restoring backup: ' + (data.message || data.error || 'Unknown error'));
        }
    })
    .catch(error => {
        alert('Error restoring backup: ' + error.message);
    });
}

async function deleteBackup(backupId) {
    if (!(await opnmgrConfirm('Are you sure you want to delete this backup? This action cannot be undone.'))) {
        return;
    }
    
    fetch('/api/delete_backup.php', {
        method: 'POST',
        headers: {
            'Content-Type': 'application/json'
        },
        body: JSON.stringify({
            backup_id: backupId,
            csrf: csrfToken
        })
    })
    .then(response => response.json())
    .then(data => {
        if (data.success) {
            alert('Backup deleted successfully!');
                loadBackups();
        } else {
            alert('Error deleting backup: ' + (data.message || data.error || 'Unknown error'));
        }
    })
    .catch(error => {
        alert('Error deleting backup: ' + error.message);
    });
}

// Command Log Functions
function loadCommandLog() {
    const selectedTimezone = document.getElementById('commandLogTimezone').value || 'America/New_York';
    fetch(`/api/get_command_log.php?firewall_id=${firewallId}&timezone=${encodeURIComponent(selectedTimezone)}`)
        .then(response => response.json())
        .then(data => {
            document.getElementById('commandLogLoading').style.display = 'none';
            
            if (data.success && data.commands && data.commands.length > 0) {
                document.getElementById('commandLogContainer').style.display = 'block';
                const tbody = document.getElementById('commandLogTableBody');
                tbody.innerHTML = '';
                
                data.commands.forEach(cmd => {
                    const row = document.createElement('tr');
                    
                    // Calculate duration
                    let duration = 'N/A';
                    if (cmd.sent_at && cmd.completed_at) {
                        const sent = new Date(cmd.sent_at);
                        const completed = new Date(cmd.completed_at);
                        const diff = Math.round((completed - sent) / 1000);
                        duration = diff + 's';
                    }
                    
                    // Status badge
                    let statusBadge = '';
                    switch(cmd.status) {
                        case 'completed':
                            statusBadge = '<span class="badge bg-success">Completed</span>';
                            break;
                        case 'failed':
                            statusBadge = '<span class="badge bg-danger">Failed</span>';
                            break;
                        case 'sent':
                            statusBadge = '<span class="badge bg-info">Running</span>';
                            break;
                        case 'pending':
                            statusBadge = '<span class="badge bg-warning text-white">Pending</span>';
                            break;
                        default:
                            statusBadge = '<span class="badge bg-secondary">' + escapeHtml(cmd.status) + '</span>';
                    }
                    
                    // Output preview/button
                    let outputButton = '';
                    if (cmd.result && cmd.result.length > 0 && cmd.result !== 'success' && cmd.result !== 'failed') {
                        // Show "View Output" button for substantial output
                        const outputPreview = escapeHtml(cmd.result.substring(0, 40));
                        const isTruncated = cmd.result.length > 40 ? '...' : '';
                        outputButton = `
                            <small class="d-inline-block me-2 text-muted text-truncate fd-mw-150" title="${escapeHtml(cmd.result)}">
                                ${outputPreview}${isTruncated}
                            </small>
                            <button class="btn btn-sm btn-outline-info" data-desc="${escapeHtml(cmd.description || cmd.command || '')}" data-fd-click="showCommandOutput" data-id="${parseInt(cmd.id, 10)}">
                                <i class="fas fa-eye me-1"></i>View
                            </button>
                        `;
                    } else if (cmd.result) {
                        outputButton = `<span class="badge bg-${cmd.result === 'success' ? 'success' : 'warning text-white'}">${escapeHtml(cmd.result)}</span>`;
                    } else {
                        outputButton = '<small class="text-muted">-</small>';
                    }
                    
                    // Use formatted timestamp from API if available, otherwise format locally
                    const timeStr = cmd.created_at_formatted || new Date(cmd.created_at).toLocaleString();
                    
                    row.innerHTML = `
                        <td><small>${escapeHtml(timeStr)}</small></td>
                        <td class="small">${escapeHtml(cmd.description || 'N/A')}</td>
                        <td>${statusBadge}</td>
                        <td><small class="text-muted">${duration}</small></td>
                        <td class="text-end">${outputButton}</td>
                    `;
                    tbody.appendChild(row);
                });
            } else {
                document.getElementById('noCommands').style.display = 'block';
            }
        })
        .catch(error => {
            console.error('Error loading command log:', error);
            document.getElementById('commandLogLoading').innerHTML = '<p class="text-danger small">Error loading command log.</p>';
        });
}

function refreshCommandLogWithTimezone() {
    // Show loading state
    document.getElementById('commandLogLoading').style.display = 'block';
    document.getElementById('commandLogContainer').style.display = 'none';
    
    // Store timezone preference
    const selectedTimezone = document.getElementById('commandLogTimezone').value;
    localStorage.setItem('preferredTimezone', selectedTimezone);
    
    // Reload command log with new timezone
    loadCommandLog();
}

function showCommandOutput(commandId, description) {
    // Fetch full command details including output
    fetch(`/api/get_command_log.php?firewall_id=${firewallId}`)
        .then(response => response.json())
        .then(data => {
            if (data.success && data.commands) {
                const command = data.commands.find(cmd => cmd.id == commandId);
                if (command && command.result) {
                    const output = command.result.length > 7 ? command.result : 'No detailed output available';
                    
                    // Create modal-like display
                    const modal = document.createElement('div');
                    modal.style.cssText = 'position:fixed;top:0;left:0;width:100%;height:100%;background:rgba(0,0,0,0.8);z-index:9999;display:flex;align-items:center;justify-content:center;';
                    modal.onclick = (e) => { if (e.target === modal) modal.remove(); };
                    
                    modal.innerHTML = `
                        <div class="fd-cmd-box">
                            <div class="fd-cmd-head">
                                <h2 class="h5 fd-cmd-title">Command Output</h2>
                                <button type="button" class="fd-cmd-close" aria-label="Close">&times;</button>
                            </div>
                            <p class="fd-cmd-line"><strong>Command:</strong> ${escapeHtml(description)}</p>
                            <p class="fd-cmd-line"><strong>Status:</strong> ${escapeHtml(command.status)}</p>
                            <p class="fd-cmd-line-last"><strong>Output:</strong></p>
                            <pre class="fd-cmd-pre">${escapeHtml(output)}</pre>
                        </div>
                    `;
                    // The whole overlay: closest('div').parentElement was the inner box, which left the dark overlay behind.
                    modal.querySelector('.fd-cmd-close').addEventListener('click', function () { modal.remove(); });

                    document.body.appendChild(modal);
                }
            }
        })
        .catch(error => {
            alert('Error fetching command output: ' + error.message);
        });
}

// Load backups and command log on page load
document.addEventListener('DOMContentLoaded', function() {
    console.log('🔍 DOM Content Loaded - initializing tabs');

    // Check for hash and activate corresponding tab
    if (window.location.hash === '#ai-tab') {
        const aiTabButton = document.getElementById('ai-tab');
        if (aiTabButton) {
            const tab = new bootstrap.Tab(aiTabButton);
            tab.show();
            // Remove hash after activating tab
            history.replaceState(null, null, ' ');
        }
    }

    // #vpn opens the VPN tab (linked from the VPN pages and the topology).
    if ((window.location.hash === '#vpn' || new URLSearchParams(window.location.search).has('s2s_peer') || new URLSearchParams(window.location.search).has('ipsec_peer')) && document.getElementById('vpn-tab')) {
        new bootstrap.Tab(document.getElementById('vpn-tab')).show();
    }

    // #commands opens the Commands tab (the maintenance-window update forms post back to it, 3.130.0).
    if (window.location.hash === '#commands' && document.getElementById('commands-tab')) {
        new bootstrap.Tab(document.getElementById('commands-tab')).show();
    }

    // Debug: Check if tab elements exist
    const aiTab = document.getElementById('ai');
    const networkTab = document.getElementById('network');
    console.log('AI tab element:', aiTab);
    console.log('Network tab element:', networkTab);
    
    // Debug: Listen to Bootstrap tab events
    document.querySelectorAll('button[data-bs-toggle="tab"]').forEach(button => {
        button.addEventListener('shown.bs.tab', function (event) {
            console.log('✅ Tab shown:', event.target.getAttribute('data-bs-target'));
            const target = document.querySelector(event.target.getAttribute('data-bs-target'));
            console.log('Target element:', target);
            if (target) {
                const styles = window.getComputedStyle(target);
                console.log('Target display:', styles.display);
                console.log('Target visibility:', styles.visibility);
                console.log('Target opacity:', styles.opacity);
                console.log('Target height:', styles.height);
                console.log('Target overflow:', styles.overflow);
                console.log('Target position:', styles.position);
                console.log('Target classes:', target.className);
                
                // Check first child
                if (target.firstElementChild) {
                    const childStyles = window.getComputedStyle(target.firstElementChild);
                    console.log('First child display:', childStyles.display);
                    console.log('First child opacity:', childStyles.opacity);
                    console.log('First child element:', target.firstElementChild);
                }
                
                // Check actual dimensions
                console.log('🔍 DIMENSIONS:');
                console.log('offsetHeight:', target.offsetHeight);
                console.log('scrollHeight:', target.scrollHeight);
                console.log('clientHeight:', target.clientHeight);
                console.log('offsetWidth:', target.offsetWidth);
                console.log('getBoundingClientRect:', target.getBoundingClientRect());
                
                // Check if it's being rendered
                const rect = target.getBoundingClientRect();
                if (rect.height === 0) {
                    console.error('❌ TAB HAS ZERO HEIGHT! Forcing height...');
                    
                    // Check ENTIRE parent chain
                    let element = target;
                    let depth = 0;
                    console.log('🔍 PARENT CHAIN:');
                    while (element && depth < 10) {
                        console.log(`Level ${depth}:`, element.tagName, element.className, element.id, 'offsetHeight:', element.offsetHeight);
                        element = element.parentElement;
                        depth++;
                    }
                    
                    // Force display
                    target.style.display = 'block !important';
                    target.style.position = 'relative';
                    target.style.minHeight = '600px !important';
                    target.style.height = 'auto !important';
                    target.style.visibility = 'visible !important';
                    target.style.opacity = '1 !important';
                    
                    // Try again after forcing
                    setTimeout(() => {
                        const newRect = target.getBoundingClientRect();
                        console.log('After forcing - height:', newRect.height);
                        console.log('After forcing - offsetHeight:', target.offsetHeight);
                    }, 100);
                }
            }
        });
        button.addEventListener('show.bs.tab', function (event) {
            console.log('🔄 Tab showing:', event.target.getAttribute('data-bs-target'));
        });
    });
    
    // Load saved timezone preference
    const savedTimezone = localStorage.getItem('preferredTimezone');
    if (savedTimezone) {
        const timezoneSelect = document.getElementById('commandLogTimezone');
        if (timezoneSelect) {
            timezoneSelect.value = savedTimezone;
        }
    }
    
    loadBackups();
    loadAISettings();
    loadCommandLog();
    
    // Initialize network tools terminal
    const diagnosticOutput = document.getElementById('diagnosticOutput');
    if (diagnosticOutput && diagnosticOutput.innerHTML.trim() === '') {
        addDiagnosticOutput('Network diagnostic tools ready. Select a tool above to begin.', 'info');
    }
    
    // Load bandwidth test history
    loadBandwidthHistory();
});

// Repair Agent via SSH
function copyReinstallCmd(btn) {
    // The command is multi-line with shell continuations; it is copied exactly
    // as displayed so it pastes into a console and runs as-is.
    const text = document.getElementById('reinstallCmd').innerText;
    const done = () => {
        const original = btn.innerHTML;
        btn.innerHTML = '<i class="fas fa-check"></i> Copied';
        setTimeout(() => { btn.innerHTML = original; }, 1500);
    };
    // navigator.clipboard needs a secure context and is not always available.
    if (navigator.clipboard && window.isSecureContext) {
        navigator.clipboard.writeText(text).then(done).catch(() => fallbackCopy(text, done));
    } else {
        fallbackCopy(text, done);
    }
}

function fallbackCopy(text, done) {
    const ta = document.createElement('textarea');
    ta.value = text;
    ta.style.position = 'fixed';
    ta.style.opacity = '0';
    document.body.appendChild(ta);
    ta.select();
    try { document.execCommand('copy'); done(); } catch (e) { alert('Copy failed - select the text manually.'); }
    document.body.removeChild(ta);
}

async function repairAgent() {
    if (!(await opnmgrConfirm('Update/Repair the agent on this firewall?\n\nThis will:\n• SSH into the firewall\n• Stop any running agent processes\n• Download and install the latest agent\n• Configure and start the agent\n\nNote: This requires SSH access to be configured.\n\nContinue?'))) {
        return;
    }

    const btn = document.getElementById('repairAgentBtn');
    const originalHtml = btn.innerHTML;
    btn.disabled = true;
    btn.innerHTML = '<i class="fas fa-spinner fa-spin"></i> Starting...';

    // Show progress modal
    showRepairProgress();

    fetch('api/repair_agent_ssh.php', {
        method: 'POST',
        headers: {
            'Content-Type': 'application/x-www-form-urlencoded',
            'X-CSRF-Token': csrfToken
        },
        body: 'firewall_id=<?php echo $id; ?>&csrf_token=' + encodeURIComponent(csrfToken)
    })
    .then(response => response.json())
    .then(data => {
        if (data.success) {
            // Start polling for status updates
            pollRepairStatus(data.session_id, btn, originalHtml);
        } else {
            alert('Error: ' + (data.error || 'Unknown error') + '\n\n' + (data.note || ''));
            btn.disabled = false;
            btn.innerHTML = originalHtml;
            hideRepairProgress();
        }
    })
    .catch(error => {
        alert('Error starting repair: ' + error.message);
        btn.disabled = false;
        btn.innerHTML = originalHtml;
        hideRepairProgress();
    });
}

function pollRepairStatus(sessionId, btn, originalHtml) {
    // Give up rather than spin forever. The repair itself is bounded, so a poll
    // still running after this means something upstream stopped answering.
    const startedAt = Date.now();
    const MAX_MS = 5 * 60 * 1000;

    const finish = (interval, message) => {
        clearInterval(interval);
        hideRepairProgress();
        alert(message);
        btn.disabled = false;
        btn.innerHTML = originalHtml;
    };

    const interval = setInterval(() => {
        if (Date.now() - startedAt > MAX_MS) {
            finish(interval, '❌ Repair timed out after 5 minutes.\n\nCheck the agent log on the manager.');
            return;
        }
        fetch('api/repair_status.php?session_id=' + encodeURIComponent(sessionId))
        .then(response => response.json())
        .then(data => {
            // A response saying success:false used to fall through to nothing at
            // all, so the modal sat at "Initializing... 0%" indefinitely. Any
            // outcome now ends the poll and says what happened.
            if (!data.success) {
                finish(interval, '❌ ' + (data.error || 'Repair status unavailable'));
                return;
            }
            if (data.success) {
                updateRepairProgress(data.progress, data.current_step);

                if (data.status === 'complete') {
                    clearInterval(interval);
                    updateRepairProgress(100, 'Repair completed successfully!');
                    setTimeout(() => {
                        hideRepairProgress();
                        alert('✅ Agent repair completed successfully!\n\nThe page will reload to show the updated status.');
                        location.reload();
                    }, 2000);
                } else if (data.status === 'error' || data.status === 'timeout') {
                    clearInterval(interval);
                    hideRepairProgress();
                    alert('❌ Error: ' + (data.error || 'Repair failed'));
                    btn.disabled = false;
                    btn.innerHTML = originalHtml;
                }
            }
        })
        .catch(error => {
            clearInterval(interval);
            hideRepairProgress();
            alert('Error checking repair status: ' + error.message);
            btn.disabled = false;
            btn.innerHTML = originalHtml;
        });
    }, 2000); // Poll every 2 seconds
}

function showRepairProgress() {
    const modal = document.createElement('div');
    modal.id = 'repairProgressModal';
    modal.style.cssText = 'position: fixed; top: 0; left: 0; width: 100%; height: 100%; background: rgba(0,0,0,0.7); display: flex; align-items: center; justify-content: center; z-index: 9999;';

    modal.innerHTML = `
        <div class="fd-repair-box">
            <h2 class="h4 fd-repair-title"><i class="fas fa-tools"></i> Agent Repair in Progress</h2>
            <div class="fd-repair-well">
                <div id="repairProgressBar" class="fd-repair-bar">
                    <span id="repairProgressText" class="fd-repair-pct">0%</span>
                </div>
            </div>
            <div id="repairCurrentStep" class="fd-repair-step">
                Initializing...
            </div>
        </div>
    `;

    document.body.appendChild(modal);
}

function updateRepairProgress(progress, step) {
    const progressBar = document.getElementById('repairProgressBar');
    const progressText = document.getElementById('repairProgressText');
    const stepText = document.getElementById('repairCurrentStep');

    if (progressBar && progressText && stepText) {
        progressBar.style.width = progress + '%';
        progressText.textContent = progress + '%';
        stepText.textContent = step;
    }
}

function hideRepairProgress() {
    const modal = document.getElementById('repairProgressModal');
    if (modal) {
        modal.remove();
    }
}

// Reboot firewall
async function rebootFirewall() {
    if (!(await opnmgrConfirm('⚠️ WARNING: This will reboot the firewall!\n\nThe firewall will be offline for 1-3 minutes.\n\nContinue?'))) {
        return;
    }
    
    const btn = document.getElementById('rebootBtn');
    btn.disabled = true;
    btn.innerHTML = '<i class="fas fa-spinner fa-spin me-1"></i>Rebooting...';
    
    fetch('api/reboot_firewall.php?id=<?php echo $id; ?>')
    .then(response => response.json())
    .then(data => {
        if (data.success) {
            alert('✅ Reboot command sent!\n\nThe firewall is rebooting now.\nIt will be offline for 1-3 minutes.\n\nMonitor the status on this page.');
            setTimeout(() => location.reload(), 3000);
        } else {
            alert('❌ Error: ' + data.error);
            btn.disabled = false;
            btn.innerHTML = '<i class="fas fa-power-off me-1"></i>Reboot';
        }
    })
    .catch(error => {
        alert('❌ Error sending reboot command: ' + error.message);
        btn.disabled = false;
        btn.innerHTML = '<i class="fas fa-power-off me-1"></i>Reboot';
    });
}

async function resetAgent() {
    if (!(await opnmgrConfirm('⚠️ This will force restart the agent.\n\nThe firewall status may briefly be unavailable.\n\nContinue?'))) {
        return;
    }

    const btn = document.getElementById('resetAgentBtn');
    btn.disabled = true;
    const originalHtml = btn.innerHTML;
    btn.innerHTML = '<i class="fas fa-spinner fa-spin me-1"></i>Resetting...';

    fetch('api/reset_agent.php', {
        method: 'POST',
        headers: {
            'Content-Type': 'application/x-www-form-urlencoded',
            'X-CSRF-Token': csrfToken
        },
        body: 'firewall_id=<?php echo $id; ?>&csrf_token=' + encodeURIComponent(csrfToken)
    })
    .then(response => response.json())
    .then(data => {
        if (data.success) {
            alert('✅ Agent reset command queued!\n\nThe agent will restart within 1-2 minutes.');
            setTimeout(() => {
                btn.disabled = false;
                btn.innerHTML = originalHtml;
            }, 2000);
        } else {
            alert('❌ Error: ' + (data.error || 'Unknown error'));
            btn.disabled = false;
            btn.innerHTML = originalHtml;
        }
    })
    .catch(error => {
        alert('❌ Error sending reset command: ' + error.message);
        btn.disabled = false;
        btn.innerHTML = originalHtml;
    });
}

async function updateAgent(firewallId) {
    // The click event, captured before the confirmation dialog (window.event is gone after an await).
    const event = window.event;
    if (!(await opnmgrConfirm('🔄 Update the agent to the latest version?\n\nThis will:\n• Download version <?php echo LATEST_AGENT_VERSION; ?>\n• Install the update\n• Restart the agent\n\nThe update will complete within 2-3 minutes.\n\nContinue?'))) {
        return;
    }

    // Show loading state
    const btn = event.target;
    btn.disabled = true;
    const originalHtml = btn.innerHTML;
    btn.innerHTML = '<i class="fas fa-spinner fa-spin me-1"></i>Updating...';

    fetch('/api/trigger_agent_update.php', {
        method: 'POST',
        headers: {
            'Content-Type': 'application/json',
            'X-CSRF-Token': csrfToken
        },
        body: JSON.stringify({firewall_id: firewallId, csrf: csrfToken})
    })
    .then(response => response.json())
    .then(data => {
        if (data.success) {
            alert('✅ Agent update queued!\n\nThe firewall will update to version <?php echo LATEST_AGENT_VERSION; ?> within 2-3 minutes.\n\nThe page will reload to show the new version.');
            setTimeout(() => {
                window.location.reload();
            }, 3000);
        } else {
            alert('❌ Error: ' + (data.message || 'Unknown error'));
            btn.disabled = false;
            btn.innerHTML = originalHtml;
        }
    })
    .catch(error => {
        alert('❌ Error queuing update: ' + error.message);
        btn.disabled = false;
        btn.innerHTML = originalHtml;
    });
}

function generateEnrollmentKey() {
    const btn = document.getElementById('enrollKeyBtn');
    btn.disabled = true;
    const originalHtml = btn.innerHTML;
    btn.innerHTML = '<i class="fas fa-spinner fa-spin me-1"></i>Generating...';

    fetch('api/enrollment_key.php', {
        method: 'POST',
        headers: {
            'Content-Type': 'application/json',
            'X-CSRF-Token': csrfToken
        },
        body: JSON.stringify({firewall_id: <?php echo $id; ?>, csrf: csrfToken})
    })
    .then(response => response.json())
    .then(data => {
        btn.disabled = false;
        btn.innerHTML = originalHtml;

        if (data.success) {
            // Show modal with enrollment key
            showEnrollmentKeyModal(data.enrollment_key, data.expires_at);
        } else {
            alert('❌ Error: ' + (data.message || 'Unknown error'));
        }
    })
    .catch(error => {
        alert('❌ Error generating enrollment key: ' + error.message);
        btn.disabled = false;
        btn.innerHTML = originalHtml;
    });
}

function showEnrollmentKeyModal(key, expiresAt) {
    // Create modal if it doesn't exist
    let modal = document.getElementById('enrollmentKeyModal');
    if (!modal) {
        modal = document.createElement('div');
        modal.id = 'enrollmentKeyModal';
        modal.className = 'modal fade';
        modal.innerHTML = `
            <div class="modal-dialog modal-lg">
                <div class="modal-content">
                    <div class="modal-header border-secondary">
                        <h2 class="h5 modal-title"><i class="fas fa-key me-2"></i>Enrollment Key</h2>
                        <button type="button" class="btn-close btn-close-white" data-bs-dismiss="modal" aria-label="Close"></button>
                    </div>
                    <div class="modal-body">
                        <p class="mb-3">Copy this enrollment key and paste it into the OPNManager Agent plugin on your OPNsense firewall:</p>
                        <div class="mb-3">
                            <label class="form-label" for="enrollmentKeyValue">Enrollment Key:</label>
                            <div class="input-group">
                                <input type="text" id="enrollmentKeyValue" class="form-control font-monospace" readonly>
                                <button class="btn btn-primary" data-fd-click="copyEnrollmentKey">
                                    <i class="fas fa-copy me-1"></i>Copy
                                </button>
                            </div>
                        </div>
                        <div class="alert alert-info">
                            <i class="fas fa-info-circle me-2"></i>
                            This key expires on: <strong id="enrollmentKeyExpires"></strong>
                        </div>
                        <div class="alert alert-secondary">
                            <h3 class="h6"><i class="fas fa-list-ol me-2"></i>Instructions:</h3>
                            <ol class="mb-0">
                                <li>On OPNsense, go to <strong>Services → OPNManager Agent</strong></li>
                                <li>Paste this enrollment key in the <strong>Quick Enrollment</strong> section</li>
                                <li>Click <strong>Enroll</strong> to automatically configure the agent</li>
                            </ol>
                        </div>
                    </div>
                    <div class="modal-footer border-secondary">
                        <button type="button" class="btn btn-secondary" data-bs-dismiss="modal">Close</button>
                    </div>
                </div>
            </div>
        `;
        document.body.appendChild(modal);
    }

    // Update values
    document.getElementById('enrollmentKeyValue').value = key;
    document.getElementById('enrollmentKeyExpires').textContent = new Date(expiresAt).toLocaleString();

    // Show modal
    const bsModal = new bootstrap.Modal(modal);
    bsModal.show();
}

function copyEnrollmentKey() {
    const input = document.getElementById('enrollmentKeyValue');
    input.select();
    document.execCommand('copy');

    // Show feedback
    const btn = event.target.closest('button');
    const originalHtml = btn.innerHTML;
    btn.innerHTML = '<i class="fas fa-check me-1"></i>Copied!';
    btn.classList.remove('btn-primary');
    btn.classList.add('btn-success');

    setTimeout(() => {
        btn.innerHTML = originalHtml;
        btn.classList.remove('btn-success');
        btn.classList.add('btn-primary');
    }, 2000);
}
</script>

<script src="/assets/vendor/chartjs-4.5.1/chart.umd.min.js"></script>
<script nonce="<?= htmlspecialchars(csp_nonce()) ?>">
// Design-system colours for charts (3.92.0): read from the --cs-* tokens so charts follow light and dark themes.
const cv = (n) => getComputedStyle(document.documentElement).getPropertyValue('--cs-color-' + n).trim();
const cva = (n, a) => { const h = cv(n).replace('#', ''); return 'rgba(' + parseInt(h.substr(0, 2), 16) + ',' + parseInt(h.substr(2, 2), 16) + ',' + parseInt(h.substr(4, 2), 16) + ',' + a + ')'; };
// Chart background: the card surface (it was a fixed near-black, which showed as black boxes in the light theme).
const darkBackgroundPlugin = {
    id: 'darkBackground',
    beforeDraw: (chart) => {
        const ctx = chart.ctx;
        ctx.save();
        ctx.fillStyle = cv('bg-surface');
        ctx.fillRect(0, 0, chart.width, chart.height);
        ctx.restore();
    }
};

// Store chart instances globally
let trafficChart = null;
let cpuChart = null;
let memoryChart = null;
let diskChart = null;
let latencyChart = null;
let speedtestChart = null;

// Update time label
function updateTimeLabel(days) {
    // Time label already shown in dropdown selector - don't duplicate it
}

// Initialize or update charts
function updateCharts() {
    const hours = document.getElementById('timeFrameSelect')?.value || 24;

    // Update traffic chart
    updateTrafficChart(hours);

    // Update system stats charts
    updateSystemCharts();
}

// Update traffic chart
function updateTrafficChart(hours) {

    // Traffic Chart
    const trafficCtx = document.getElementById('trafficChart');
    if (trafficCtx) {
        const url = `/api/get_traffic_stats.php?firewall_id=<?php echo $firewall['id']; ?>&hours=${hours}`;
        fetch(url, {credentials: 'include'})
            .then(r => {
                console.log('Traffic response status:', r.status);
                return r.json();
            })
            .then(data => {
                console.log('Traffic data received:', data);
                console.log('Traffic labels:', data.labels);
                console.log('Traffic inbound:', data.inbound);
                console.log('Traffic outbound:', data.outbound);
                
                if (!data.success) {
                    const ctx = trafficCtx.getContext('2d');
                    ctx.fillStyle = cv('text-muted');
                    ctx.font = '14px Arial';
                    ctx.fillText('Error loading data', 50, 100);
                    return;
                }
                
                // Destroy existing chart if it exists
                if (trafficChart) {
                    console.log('Destroying existing traffic chart');
                    trafficChart.destroy();
                }
                
                console.log('Creating new traffic chart with', data.labels.length, 'data points');
                
                // Use p95 to cap Y-axis so spikes don't distort the chart
                const trafficYMax = data.p95 ? Math.ceil(data.p95 * 1.3) : undefined;

                trafficChart = new Chart(trafficCtx, {
                    type: 'line',
                    data: {
                        labels: data.labels || [],
                        datasets: [{
                            label: `Inbound (${data.unit || 'Mb/s'})`,
                            data: data.inbound || [],
                            borderColor: cv('chart-2'),
                            backgroundColor: cva('chart-2', 0.12),
                            borderWidth: 2,
                            fill: true,
                            tension: 0,
                            pointRadius: 0,
                            pointHoverRadius: 4
                        }, {
                            label: `Outbound (${data.unit || 'Mb/s'})`,
                            data: data.outbound || [],
                            borderColor: cv('chart-1'),
                            backgroundColor: 'rgba(102, 126, 234, 0.1)',
                            borderWidth: 2,
                            fill: true,
                            tension: 0,
                            pointRadius: 0,
                            pointHoverRadius: 4
                        }]
                    },
                    options: {
                        responsive: true,
                        maintainAspectRatio: false,
                        devicePixelRatio: window.devicePixelRatio || 2,
                        plugins: {
                            legend: { labels: { color: cv('text-primary') } }
                        },
                        scales: {
                            y: {
                                beginAtZero: true,
                                suggestedMax: trafficYMax,
                                title: { display: true, text: data.unit || 'Mb/s', color: cv('text-primary') },
                                ticks: { color: cv('chart-axis') },
                                grid: { color: cv('chart-grid') }
                            },
                            x: {
                                ticks: { color: cv('chart-axis') },
                                grid: { color: cv('chart-grid') }
                            }
                        }
                    },
                    plugins: [darkBackgroundPlugin]
                });

                // Update traffic stats
                const inStats = calculateStats(data.inbound || []);
                const outStats = calculateStats(data.outbound || []);
                const unit = data.unit || 'Mb/s';

                document.getElementById('trafficInAvg').textContent = inStats.avg + ' ' + unit;
                document.getElementById('trafficInPeak').textContent = inStats.peak + ' ' + unit;
                document.getElementById('trafficInLow').textContent = inStats.low + ' ' + unit;
                document.getElementById('trafficOutAvg').textContent = outStats.avg + ' ' + unit;
                document.getElementById('trafficOutPeak').textContent = outStats.peak + ' ' + unit;
                document.getElementById('trafficOutLow').textContent = outStats.low + ' ' + unit;

                // Disable anti-aliasing for crisp lines
                const ctx = trafficCtx.getContext('2d');
                ctx.imageSmoothingEnabled = false;
            })
            .catch(err => {
                console.error('Traffic chart error:', err);
                const ctx = trafficCtx.getContext('2d');
                ctx.fillStyle = cv('text-muted');
                ctx.font = '14px Arial';
                ctx.fillText('No data available', 50, 100);
            });
    }
    
    // Update system stats charts too
    if (typeof updateSystemCharts === 'function') {
        updateSystemCharts();
    }
}

// Helper function to calculate stats
function calculateStats(dataArray) {
    if (!dataArray || dataArray.length === 0) {
        return { avg: 0, peak: 0, low: 0 };
    }
    const validData = dataArray.filter(v => v !== null && v !== undefined);
    if (validData.length === 0) {
        return { avg: 0, peak: 0, low: 0 };
    }
    const sum = validData.reduce((a, b) => a + b, 0);
    return {
        avg: (sum / validData.length).toFixed(2),
        peak: Math.max(...validData).toFixed(2),
        low: Math.min(...validData).toFixed(2)
    };
}

// Fetch and update system stats charts
// A value of null means that leg was not measured (failed or never run):
// show a dash, not "null Mbps" or a fake 0. With a provisioned link speed
// set on the firewall, each figure also shows its share of the circuit.
function renderSpeedtestStats(data) {
    const link = data.link || {};
    const fmt = (v, cap) => {
        if (v === null || v === undefined) return '—';
        const pct = cap ? ' (' + Math.round(v / cap * 100) + '%)' : '';
        return (v >= 1000 ? (v / 1000).toFixed(2) + ' Gbps' : Math.round(v) + ' Mbps') + pct;
    };
    const set = (id, v, cap) => { const el = document.getElementById(id); if (el) el.textContent = fmt(v, cap); };
    set('downloadAvg', data.stats.download.avg, link.down_mbps);
    set('downloadPeak', data.stats.download.peak, link.down_mbps);
    set('downloadLow', data.stats.download.low, link.down_mbps);
    set('uploadAvg', data.stats.upload.avg, link.up_mbps);
    set('uploadPeak', data.stats.upload.peak, link.up_mbps);
    set('uploadLow', data.stats.upload.low, link.up_mbps);
    const note = document.getElementById('speedtestNote');
    if (note) {
        const last = (data.meta || []).slice(-1)[0] || {};
        let t = data.note || '';
        if (last.server) t += ' Last: ' + (last.engine === 'ookla' ? 'Ookla ' : '') + last.server.replace(/^(WAN|OOKLA)-/, '') + (last.streams ? ', ' + last.streams + ' streams' : '') + '.';
        if (last.local_cpu_per_stream !== null && last.local_cpu_per_stream !== undefined && last.local_cpu_per_stream >= 85) t += ' iperf3 used ~' + last.local_cpu_per_stream + '% CPU per stream on the firewall — the result may be CPU-limited.';
        if (data.failed_tests) t += ' ' + data.failed_tests + ' failed test(s) in this period are excluded.';
        if (!link.down_mbps) t += ' Set the provisioned link speed on the firewall to see results as a share of the circuit.';
        note.textContent = t;
    }
}

function updateSystemCharts() {
    const hours = document.getElementById('timeFrameSelect')?.value || 24;
    const firewallId = <?php echo $firewall['id']; ?>;

    // CPU Chart
    fetch(`/api/get_system_stats.php?firewall_id=${firewallId}&hours=${hours}&metric=cpu`, {credentials: 'include'})
        .then(r => r.json())
        .then(data => {
            console.log('CPU data received:', data);
            console.log('CPU labels:', data.labels, 'load_1min:', data.load_1min);
            if (data.success && cpuChart) {
                cpuChart.data.labels = data.labels || [];
                cpuChart.data.datasets = [{
                    label: '1 min avg',
                    data: data.load_1min || [],
                    borderColor: cv('chart-3'),
                    backgroundColor: cva('chart-3', 0.12),
                    borderWidth: 2,
                    fill: true,
                    tension: 0,
                    pointRadius: 0,
                    pointHoverRadius: 4
                }];
                // Cap Y-axis at p95 to prevent spike distortion
                if (data.p95) {
                    cpuChart.options.scales.y.suggestedMax = Math.ceil(data.p95 * 1.3 * 100) / 100;
                }
                cpuChart.update();
                console.log('CPU chart updated with', data.labels.length, 'data points');

                // Update stats
                const cpuStats = calculateStats(data.load_1min || []);
                document.getElementById('cpuAvg').textContent = cpuStats.avg;
                document.getElementById('cpuPeak').textContent = cpuStats.peak;
                document.getElementById('cpuLow').textContent = cpuStats.low;
            }
        })
        .catch(err => console.error('CPU chart error:', err));
    
    // Memory Chart
    fetch(`/api/get_system_stats.php?firewall_id=${firewallId}&hours=${hours}&metric=memory`, {credentials: 'include'})
        .then(r => r.json())
        .then(data => {
            console.log('Memory data received:', data);
            console.log('Memory labels:', data.labels, 'usage:', data.usage);
            if (data.success && memoryChart) {
                memoryChart.data.labels = data.labels || [];
                memoryChart.data.datasets = [{
                    label: 'Memory Usage %',
                    data: data.usage || [],
                    borderColor: cv('chart-4'),
                    backgroundColor: cva('chart-4', 0.12),
                    borderWidth: 2,
                    fill: true,
                    tension: 0,
                    pointRadius: 0,
                    pointHoverRadius: 4
                }];
                memoryChart.update();
                console.log('Memory chart updated with', data.labels.length, 'data points');

                // Update stats
                const memStats = calculateStats(data.usage || []);
                document.getElementById('memoryAvg').textContent = memStats.avg + '%';
                document.getElementById('memoryPeak').textContent = memStats.peak + '%';
                document.getElementById('memoryLow').textContent = memStats.low + '%';
            }
        })
        .catch(err => console.error('Memory chart error:', err));
    
    // Disk Chart
    fetch(`/api/get_system_stats.php?firewall_id=${firewallId}&hours=${hours}&metric=disk`, {credentials: 'include'})
        .then(r => r.json())
        .then(data => {
            console.log('Disk data received:', data);
            console.log('Disk labels:', data.labels, 'usage:', data.usage);
            if (data.success && diskChart) {
                diskChart.data.labels = data.labels || [];
                diskChart.data.datasets = [{
                    label: 'Disk Usage %',
                    data: data.usage || [],
                    borderColor: cv('chart-5'),
                    backgroundColor: cva('chart-5', 0.12),
                    borderWidth: 2,
                    fill: true,
                    tension: 0,
                    pointRadius: 0,
                    pointHoverRadius: 4
                }];
                diskChart.update();

                // Update stats
                const diskStats = calculateStats(data.usage || []);
                document.getElementById('diskAvg').textContent = diskStats.avg + '%';
                document.getElementById('diskPeak').textContent = diskStats.peak + '%';
                document.getElementById('diskLow').textContent = diskStats.low + '%';
            }
        })
        .catch(err => console.error('Disk chart error:', err));
    
    // Latency Chart
    fetch(`/api/get_latency_stats.php?firewall_id=${firewallId}&hours=${hours}`, {credentials: 'include'})
        .then(r => {
            console.log('Latency response status:', r.status);
            return r.json();
        })
        .then(data => {
            console.log('Latency data received:', data);
            if (data.success && latencyChart) {
                console.log('Updating latency chart with', data.labels.length, 'labels and', data.latency.length, 'data points');
                latencyChart.data.labels = data.labels || [];
                latencyChart.data.datasets = [{
                    label: 'Latency (ms)',
                    data: data.latency || [],
                    borderColor: cv('chart-6'),
                    backgroundColor: cva('chart-6', 0.12),
                    borderWidth: 2,
                    fill: true,
                    tension: 0,
                    pointRadius: 0,
                    pointHoverRadius: 4
                }];
                // Cap Y-axis at p95 to prevent spike distortion
                if (data.p95) {
                    latencyChart.options.scales.y.suggestedMax = Math.ceil(data.p95 * 1.3);
                }
                latencyChart.update();

                // Update stats
                const latStats = calculateStats(data.latency || []);
                document.getElementById('latencyAvg').textContent = latStats.avg + ' ms';
                document.getElementById('latencyPeak').textContent = latStats.peak + ' ms';
                document.getElementById('latencyLow').textContent = latStats.low + ' ms';
            } else if (!data.success) {
                console.error('Latency API error:', data.error);
            } else {
                console.error('latencyChart not initialized');
            }
        })
        .catch(err => console.error('Latency chart error:', err));
    
    // SpeedTest Chart
    fetch(`/api/get_speedtest_results.php?firewall_id=${firewallId}&hours=${hours}`)
        .then(r => {
            console.log('SpeedTest response status:', r.status);
            return r.json();
        })
        .then(data => {
            console.log('SpeedTest data received:', data);
            if (data.success && speedtestChart) {
                // Limit to last 20 data points for cleaner display
                const maxPoints = 20;
                const labels = (data.labels || []).slice(-maxPoints);
                const downloadData = (data.download || []).slice(-maxPoints);
                const uploadData = (data.upload || []).slice(-maxPoints);

                console.log('Updating speedtest chart with', labels.length, 'data points');
                speedtestChart.data.labels = labels;
                speedtestChart.data.datasets = [
                    {
                        label: 'Download (Mbps)',
                        data: downloadData,
                        borderColor: cv('chart-2'),
                        backgroundColor: cva('chart-2', 0.12),
                        borderWidth: 2,
                        fill: true,
                        tension: 0.3,
                        pointRadius: 4,
                        pointHoverRadius: 7,
                        yAxisID: 'y'
                    },
                    {
                        label: 'Upload (Mbps)',
                        data: uploadData,
                        borderColor: cv('chart-3'),
                        backgroundColor: cva('chart-3', 0.12),
                        borderWidth: 2,
                        fill: true,
                        tension: 0.3,
                        pointRadius: 4,
                        pointHoverRadius: 7,
                        yAxisID: 'y'
                    }
                ];
                speedtestChart.update('none'); // Use 'none' mode for instant update without animation

                // Update stats
                if (data.stats) {
                    renderSpeedtestStats(data);
                }
            } else if (!data.success) {
                console.error('SpeedTest API error:', data.error);
            } else {
                console.error('speedtestChart not initialized');
            }
        })
        .catch(err => console.error('SpeedTest chart error:', err));
}

// Update speedtest chart with fresh data
function updateSpeedtestChart() {
    const firewallId = new URLSearchParams(window.location.search).get('id') || '<?php echo $firewall['id']; ?>';
    const days = 7; // Default to 7 days

    console.log('Updating speedtest chart for firewall', firewallId);

    fetch(`/api/get_speedtest_results.php?firewall_id=${firewallId}&hours=${hours}`)
        .then(r => {
            console.log('SpeedTest response status:', r.status);
            return r.json();
        })
        .then(data => {
            console.log('SpeedTest data received:', data);
            if (data.success && speedtestChart) {
                // Limit to last 20 data points for cleaner display
                const maxPoints = 20;
                const labels = (data.labels || []).slice(-maxPoints);
                const downloadData = (data.download || []).slice(-maxPoints);
                const uploadData = (data.upload || []).slice(-maxPoints);

                console.log('Updating speedtest chart with', labels.length, 'data points');
                speedtestChart.data.labels = labels;
                speedtestChart.data.datasets = [
                    {
                        label: 'Download (Mbps)',
                        data: downloadData,
                        borderColor: cv('chart-2'),
                        backgroundColor: cva('chart-2', 0.12),
                        borderWidth: 2,
                        fill: true,
                        tension: 0.3,
                        pointRadius: 4,
                        pointHoverRadius: 7,
                        yAxisID: 'y'
                    },
                    {
                        label: 'Upload (Mbps)',
                        data: uploadData,
                        borderColor: cv('chart-3'),
                        backgroundColor: cva('chart-3', 0.12),
                        borderWidth: 2,
                        fill: true,
                        tension: 0.3,
                        pointRadius: 4,
                        pointHoverRadius: 7,
                        yAxisID: 'y'
                    }
                ];
                speedtestChart.update('none'); // Use 'none' mode for instant update without animation

                // Update stats
                if (data.stats) {
                    renderSpeedtestStats(data);
                }
            } else if (!data.success) {
                console.error('SpeedTest API error:', data.error);
            } else {
                console.error('speedtestChart not initialized');
            }
        })
        .catch(err => console.error('SpeedTest chart error:', err));
}

// Trigger speedtest on-demand
function triggerSpeedtest() {
    const button = document.getElementById('speedtestButton');
    const firewallId = new URLSearchParams(window.location.search).get('id') || '<?php echo $firewall['id']; ?>';

    if (!firewallId) {
        alert('Firewall ID not found');
        return;
    }

    // Disable button and show loading state
    button.disabled = true;
    const originalHtml = button.innerHTML;
    button.innerHTML = '<i class="fas fa-spinner fa-spin me-1"></i> Running...';

    fetch(`/api/trigger_speedtest.php?firewall_id=${firewallId}`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'X-CSRF-Token': csrfToken }
    })
    .then(response => response.json())
    .then(data => {
        if (data.success) {
            button.innerHTML = '<i class="fas fa-check me-1"></i> Queued!';

            // Show info message
            console.log('Speedtest queued successfully. Will refresh results in 20 seconds...');

            // Auto-refresh chart after 20 seconds (enough time for agent to run test)
            setTimeout(() => {
                button.innerHTML = '<i class="fas fa-sync fa-spin me-1"></i> Updating...';
                updateSpeedtestChart(); // Refresh the chart data
                setTimeout(() => {
                    button.disabled = false;
                    button.innerHTML = originalHtml;
                }, 2000);
            }, 20000);
        } else {
            alert('Error: ' + (data.error || 'Failed to queue speedtest'));
            button.disabled = false;
            button.innerHTML = originalHtml;
        }
    })
    .catch(err => {
        console.error('Speedtest trigger error:', err);
        alert('Error triggering speedtest: ' + err.message);
        button.disabled = false;
        button.innerHTML = originalHtml;
    });
}

// Initialize on page load
document.addEventListener('DOMContentLoaded', function() {
    console.log('DOM Content Loaded');
    console.log('Chart.js available:', typeof Chart !== 'undefined');
    console.log('Traffic canvas:', document.getElementById('trafficChart'));
    console.log('CPU canvas:', document.getElementById('cpuChart'));
    
    updateCharts(); // This now handles the traffic chart
    
    // Initialize CPU Chart
    const cpuCtx = document.getElementById('cpuChart');
    if (cpuCtx) {
        cpuChart = new Chart(cpuCtx, {
            type: 'line',
            data: { labels: [], datasets: [{ label: 'Loading...', data: [], borderColor: cv('chart-3'), backgroundColor: cva('chart-3', 0.12) }] },
            options: {
                responsive: true,
                maintainAspectRatio: false,
                devicePixelRatio: window.devicePixelRatio || 2,
                plugins: { legend: { labels: { color: cv('text-primary') } } },
                scales: {
                    y: { 
                        title: { display: true, text: 'Load Average', color: cv('text-primary') },
                        ticks: { color: cv('chart-axis') }, 
                        grid: { color: cv('chart-grid') }
                    },
                    x: { ticks: { color: cv('chart-axis') }, grid: { color: cv('chart-grid') } }
                }
            },
            plugins: [darkBackgroundPlugin]
        });
    }
    
    // Initialize Memory Chart
    const memCtx = document.getElementById('memoryChart');
    if (memCtx) {
        memoryChart = new Chart(memCtx, {
            type: 'line',
            data: { labels: [], datasets: [{ label: 'Loading...', data: [], borderColor: cv('chart-4'), backgroundColor: cva('chart-4', 0.12) }] },
            options: {
                responsive: true,
                maintainAspectRatio: false,
                devicePixelRatio: window.devicePixelRatio || 2,
                plugins: { legend: { labels: { color: cv('text-primary') } } },
                scales: {
                    y: {
                        beginAtZero: true,
                        grace: '10%',
                        title: { display: true, text: 'Usage %', color: cv('text-primary') },
                        ticks: { color: cv('chart-axis') },
                        grid: { color: cv('chart-grid') }
                    },
                    x: { ticks: { color: cv('chart-axis') }, grid: { color: cv('chart-grid') } }
                }
            },
            plugins: [darkBackgroundPlugin]
        });
    }
    
    // Initialize Disk Chart
    const diskCtx = document.getElementById('diskChart');
    if (diskCtx) {
        diskChart = new Chart(diskCtx, {
            type: 'line',
            data: { labels: [], datasets: [{ label: 'Loading...', data: [], borderColor: cv('chart-5'), backgroundColor: cva('chart-5', 0.12) }] },
            options: {
                responsive: true,
                maintainAspectRatio: false,
                devicePixelRatio: window.devicePixelRatio || 2,
                plugins: { legend: { labels: { color: cv('text-primary') } } },
                scales: {
                    y: {
                        beginAtZero: true,
                        grace: '10%',
                        title: { display: true, text: 'Usage %', color: cv('text-primary') },
                        ticks: { color: cv('chart-axis') },
                        grid: { color: cv('chart-grid') }
                    },
                    x: { ticks: { color: cv('chart-axis') }, grid: { color: cv('chart-grid') } }
                }
            },
            plugins: [darkBackgroundPlugin]
        });
    }
    
    // Initialize Latency Chart
    const latencyCtx = document.getElementById('latencyChart');
    if (latencyCtx) {
        latencyChart = new Chart(latencyCtx, {
            type: 'line',
            data: { labels: [], datasets: [{ label: 'Latency (ms)', data: [], borderColor: cv('chart-6'), backgroundColor: cva('chart-6', 0.12) }] },
            options: {
                responsive: true,
                maintainAspectRatio: false,
                devicePixelRatio: window.devicePixelRatio || 2,
                plugins: { legend: { labels: { color: cv('text-primary') } } },
                scales: {
                    y: { 
                        beginAtZero: true,
                        title: { display: true, text: 'Latency (ms)', color: cv('text-primary') },
                        ticks: { color: cv('chart-axis') }, 
                        grid: { color: cv('chart-grid') }
                    },
                    x: { ticks: { color: cv('chart-axis') }, grid: { color: cv('chart-grid') } }
                }
            },
            plugins: [darkBackgroundPlugin]
        });
    }
    
    // Initialize SpeedTest Chart
    const speedtestCtx = document.getElementById('speedtestChart');
    if (speedtestCtx) {
        speedtestChart = new Chart(speedtestCtx, {
            type: 'line',
            data: { labels: [], datasets: [
                { label: 'Download (Mbps)', data: [], borderColor: cv('chart-2'), backgroundColor: cva('chart-2', 0.12), tension: 0.3, pointRadius: 4, pointHoverRadius: 7, borderWidth: 2, yAxisID: 'y' },
                { label: 'Upload (Mbps)', data: [], borderColor: cv('chart-3'), backgroundColor: cva('chart-3', 0.12), tension: 0.3, pointRadius: 4, pointHoverRadius: 7, borderWidth: 2, yAxisID: 'y' }
            ] },
            options: {
                responsive: true,
                maintainAspectRatio: false,
                interaction: {
                    mode: 'index',
                    intersect: false
                },
                plugins: {
                    legend: {
                        labels: {
                            color: cv('text-primary'),
                            font: { size: 13, weight: '500' },
                            padding: 15,
                            usePointStyle: true
                        }
                    },
                    tooltip: {
                        backgroundColor: cv('bg-raised'),
                        titleColor: cv('text-primary'),
                        titleFont: { size: 13, weight: 'bold' },
                        bodyColor: cv('text-primary'),
                        bodyFont: { size: 12 },
                        padding: 12,
                        borderColor: cv('border-default'),
                        borderWidth: 1,
                        displayColors: true
                    }
                },
                scales: {
                    y: {
                        beginAtZero: true,
                        title: { display: true, text: 'Speed (Mbps)', color: cv('text-primary'), font: { size: 12, weight: '500' } },
                        ticks: {
                            color: cv('chart-axis'),
                            font: { size: 11 },
                            padding: 8
                        },
                        grid: { color: 'rgba(255,255,255,0.1)', drawBorder: false, lineWidth: 1 }
                    },
                    x: {
                        ticks: {
                            color: cv('chart-axis'),
                            font: { size: 11 },
                            maxRotation: 45,
                            minRotation: 45,
                            padding: 5
                        },
                        grid: { color: 'rgba(255,255,255,0.05)', drawBorder: false }
                    }
                }
            },
            plugins: [darkBackgroundPlugin]
        });
    }
    
    // Load system stats data
    updateSystemCharts();
});

// Recolour every chart when the theme changes (System follows the OS live).
document.addEventListener('themechange', function () {
    if (!window.Chart || !Chart.instances) { return; }
    Object.values(Chart.instances).forEach(function (c) {
        const o = c.options || {};
        if (o.plugins && o.plugins.legend && o.plugins.legend.labels) { o.plugins.legend.labels.color = cv('text-primary'); }
        if (o.plugins && o.plugins.tooltip) { o.plugins.tooltip.titleColor = cv('text-primary'); o.plugins.tooltip.bodyColor = cv('text-primary'); }
        Object.values(o.scales || {}).forEach(function (sc) {
            if (sc.ticks) { sc.ticks.color = cv('chart-axis'); }
            if (sc.title) { sc.title.color = cv('text-primary'); }
            if (sc.grid) { sc.grid.color = cv('chart-grid'); }
        });
        c.update('none');
    });
});
</script>


<script nonce="<?= htmlspecialchars(csp_nonce()) ?>">
// Set the current firewall ID for use in all scripts
const currentFirewallId = <?php echo (int)$firewall['id']; ?>;

// Handle Secure Outbound Lockdown toggle
document.getElementById('secure_outbound_toggle').addEventListener('change', async function() {
    const isEnabled = this.checked;
    const firewallId = <?php echo $firewall['id']; ?>;
    
    // Show confirmation dialog
    const action = isEnabled ? 'enable' : 'disable';
    const confirmMessage = isEnabled 
        ? 'This will block ALL outbound traffic except HTTP/HTTPS and force DNS through Unbound.\n\nAre you sure you want to enable Secure Outbound Lockdown?'
        : 'This will disable Secure Outbound Lockdown and restore normal outbound rules.\n\nAre you sure?';
    
    if (!(await opnmgrConfirm(confirmMessage))) {
        // Revert toggle if user cancels
        this.checked = !isEnabled;
        return;
    }
    
    // Disable toggle while processing
    this.disabled = true;
    const originalText = this.nextElementSibling.textContent;
    this.nextElementSibling.innerHTML = '<i class="fas fa-spinner fa-spin me-2"></i>Applying configuration...';
    
    // Send configuration to server. Enabling requires the typed phrase the
    // endpoint asks for, because this blocks mail, VPN and NTP on a customer
    // network until it is removed - a single click is not enough consent.
    const formData = new FormData();
    formData.append('firewall_id', firewallId);
    formData.append('enable', isEnabled ? 1 : 0);
    formData.append('csrf_token', '<?php echo htmlspecialchars(csrf_token()); ?>');

    if (isEnabled) {
        const phrase = 'RESTRICT <?php echo htmlspecialchars($firewall['hostname'], ENT_QUOTES); ?>';
        const typed = prompt(
            'This blocks all outbound traffic from LAN except HTTP, HTTPS and DNS to the ' +
            'firewall. Mail, VPN, NTP and similar will stop working until it is removed.\n\n' +
            'Type the following to confirm:\n' + phrase
        );
        if (typed !== phrase) {
            this.checked = !isEnabled;
            this.disabled = false;
            this.nextElementSibling.innerHTML = originalText;
            if (typed !== null) { alert('Confirmation did not match. Nothing was changed.'); }
            return;
        }
        formData.append('confirm', typed);
    }

    fetch('/api/apply_secure_lockdown.php', {
        method: 'POST',
        credentials: 'same-origin',
        body: formData
    })
    .then(response => response.json())
    .then(data => {
        if (data.success) {
            // Show success message
            const alertDiv = document.createElement('div');
            alertDiv.className = 'alert alert-success alert-dismissible fade show mt-3';
            alertDiv.setAttribute('role', 'alert');
            alertDiv.innerHTML = `
                <i class="fas fa-check-circle me-2"></i>
                <strong>Success!</strong> ${data.message}
                <button type="button" class="btn-close" data-bs-dismiss="alert" aria-label="Close"></button>
            `;
            document.querySelector('.card').insertAdjacentElement('afterend', alertDiv);
            
            // Auto-dismiss after 5 seconds
            setTimeout(() => alertDiv.remove(), 5000);
            
            // Update UI to reflect status
            if (isEnabled) {
                document.getElementById('secure_outbound_toggle').classList.add('border-success');
            } else {
                document.getElementById('secure_outbound_toggle').classList.remove('border-success');
            }
        } else {
            throw new Error(data.error || 'Unknown error occurred');
        }
    })
    .catch(error => {
        console.error('Error:', error);
        alert('Failed to apply configuration: ' + error.message);
        // Revert toggle on error
        this.checked = !isEnabled;
    })
    .finally(() => {
        // Re-enable toggle
        this.disabled = false;
        this.nextElementSibling.textContent = originalText;
        });
});

// ============ SSH KEY MANAGEMENT ============
async function loadSSHKeys() {
    console.log('[SSH Keys] loadSSHKeys() called for firewall:', currentFirewallId);
    try {
        const container = document.getElementById('sshKeysList');
        console.log('[SSH Keys] Container element:', container);
        if (!container) {
            console.warn('[SSH Keys] sshKeysList container not found');
            return;
        }
        
        console.log('[SSH Keys] Fetching from /api/manage_ssh_keys.php?firewall_id=' + currentFirewallId);
        const response = await fetch(`/api/manage_ssh_keys.php?firewall_id=${currentFirewallId}`);
        
        if (!response.ok) {
            console.error(`[SSH Keys] API returned status: ${response.status}`);
            container.innerHTML = '<p class="text-warning">SSH keys service unavailable</p>';
            return;
        }
        
        const data = await response.json();
        console.log('[SSH Keys] API response:', data);
        
        if (!data || !data.success) {
            console.error('[SSH Keys] API returned error:', data);
            container.innerHTML = '<p class="text-warning">Unable to load SSH keys</p>';
            return;
        }
        
        if (data.keys && data.keys.length > 0) {
            console.log('[SSH Keys] Found ' + data.keys.length + ' keys');
            container.innerHTML = '';
            data.keys.forEach(key => {
                const keyDiv = document.createElement('div');
                keyDiv.className = 'card border-secondary mb-2';
                // Obfuscate the fingerprint - show first 8 and last 8 chars with asterisks in between
                const fp = key.fingerprint;
                const obfuscatedFp = fp.substring(0, 8) + '*'.repeat(Math.max(0, fp.length - 16)) + fp.substring(Math.max(8, fp.length - 8));
                keyDiv.innerHTML = `
                    <div class="card-body p-2">
                        <div class="row align-items-center">
                            <div class="col-md-9">
                                <div class="d-flex align-items-center justify-content-between">
                                    <div>
                                        <small>
                                            <i class="fas fa-certificate text-success me-2"></i>
                                            ${escapeHtml(key.key_type)} (${key.key_bits}b)
                                        </small>
                                    </div>
                                    <span class="badge ${key.is_active ? 'bg-success' : 'bg-secondary'} ms-2">${key.is_active ? 'ACTIVE' : 'INACTIVE'}</span>
                                </div>
                                <code class="d-block mt-1 fd-fingerprint" title="Fingerprint (obfuscated for security)">${escapeHtml(obfuscatedFp)}</code>
                                <small class="text-muted d-block text-xs">
                                    Created: ${key.created_at ? new Date(key.created_at).toLocaleDateString() : 'Unknown'}
                                </small>
                            </div>
                            <div class="col-md-3 text-end">
                                <button class="btn btn-danger btn-sm" data-fd-click="deleteSSHKey" data-id="${parseInt(key.id, 10)}" title="Delete key">
                                    <i class="fas fa-trash"></i>
                                </button>
                            </div>
                        </div>
                    </div>
                </div>
                `;
                container.appendChild(keyDiv);
            });
        } else {
            console.log('[SSH Keys] No SSH keys found');
            container.innerHTML = '<p class="text-muted">No SSH keys found. Click "Regenerate Keys" to create one.</p>';
        }
    } catch (error) {
        console.error('[SSH Keys] Error loading SSH keys:', error);
        const container = document.getElementById('sshKeysList');
        if (container) {
            container.innerHTML = '<p class="text-info">SSH keys unavailable - please check your connection</p>';
        }
    }
}

function escapeHtml(text) {
    const map = {
        '&': '&amp;',
        '<': '&lt;',
        '>': '&gt;',
        '"': '&quot;',
        "'": '&#39;'
    };
    return String(text ?? '').replace(/[&<>"']/g, m => map[m]);
}

function initializeSSHKeys() {
    console.log('[SSH Keys] initializeSSHKeys() called');
    if (document.readyState === 'loading') {
        console.log('[SSH Keys] DOM still loading, deferring...');
        document.addEventListener('DOMContentLoaded', function() {
            console.log('[SSH Keys] DOMContentLoaded fired, now loading SSH keys');
            loadSSHKeys();
            attachSecurityTabListener();
        });
    } else {
        console.log('[SSH Keys] DOM already loaded, loading SSH keys immediately');
        loadSSHKeys();
        attachSecurityTabListener();
    }
}

function attachSecurityTabListener() {
    const securityTab = document.getElementById('security-tab');
    console.log('[SSH Keys] Security tab element:', securityTab);
    if (securityTab) {
        securityTab.addEventListener('shown.bs.tab', function() {
            console.log('[SSH Keys] Security tab shown - reloading SSH Keys');
            try {
                if (typeof loadSSHKeys === 'function') {
                    loadSSHKeys();
                }
            } catch (error) {
                console.error('[SSH Keys] Error reloading SSH Keys:', error);
            }
        });
    }
}

async function regenerateSSHKeys() {
    if (!(await opnmgrConfirm('Are you sure you want to regenerate SSH keys? This will disable the current key pair.'))) {
        return;
    }
    try {
        const response = await fetch('/api/manage_ssh_keys.php', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json', 'X-CSRF-Token': csrfToken },
            body: JSON.stringify({
                action: 'regenerate',
                firewall_id: currentFirewallId,
                csrf: csrfToken
            })
        });
        const data = await response.json();
        if (data.success) {
            alert('✓ SSH keys regenerated successfully!\n\nKey Type: ' + data.key.type + '\nBits: ' + data.key.bits + '\nFingerprint: ' + data.key.fingerprint);
            loadSSHKeys();
        } else {
            alert('Error: ' + (data.message || 'Failed to regenerate SSH keys'));
        }
    } catch (error) {
        console.error('Error:', error);
        alert('Error: ' + error.message);
    }
}

async function deleteSSHKey(keyId) {
    if (!(await opnmgrConfirm('Are you sure you want to delete this SSH key?'))) {
        return;
    }
    try {
        const response = await fetch('/api/manage_ssh_keys.php', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json', 'X-CSRF-Token': csrfToken },
            body: JSON.stringify({
                action: 'delete',
                firewall_id: currentFirewallId,
                key_id: keyId,
                csrf: csrfToken
            })
        });
        const data = await response.json();
        if (data.success) {
            alert('✓ SSH key deleted successfully');
            loadSSHKeys();
        } else {
            alert('Error: ' + (data.message || 'Failed to delete SSH key'));
        }
    } catch (error) {
        console.error('Error:', error);
        alert('Error: ' + error.message);
    }
}

console.log('[SSH Keys] Script loaded, calling initializeSSHKeys');
initializeSSHKeys();

</script>

<script nonce="<?= htmlspecialchars(csp_nonce()) ?>">
// Buttons and selects name their action in data-fd-click / data-fd-change (no inline handlers under the strict CSP);
// per-row arguments come from data-id. Each action calls the same function, with the same arguments, as the old
// handler attribute did. window.event is still the click while these run synchronously.
(function () {
    'use strict';
    const id = el => Number(el.dataset.id);
    const clickActions = {
        rebootFirewall: () => rebootFirewall(),
        resetAgent: () => resetAgent(),
        generateForFirewall: el => opnmgrAgentInstall.generateForFirewall(el),
        triggerSpeedtest: () => triggerSpeedtest(),
        updateAgent: el => updateAgent(id(el)),
        repairAgent: () => repairAgent(),
        copyReinstallCmd: el => copyReinstallCmd(el),
        connectViaOnDemandTunnel: el => connectViaOnDemandTunnel(id(el)),
        createBackup: () => createBackup(),
        runManualScan: () => runManualScan(),
        runPing: () => runPing(),
        runTraceroute: () => runTraceroute(),
        runDNSLookup: () => runDNSLookup(),
        loadBandwidthHistory: () => loadBandwidthHistory(),
        clearDiagnosticOutput: () => clearDiagnosticOutput(),
        regenerateSSHKeys: () => regenerateSSHKeys(),
        deleteReport: (el, e) => deleteReport(id(el), e),
        downloadBackup: el => downloadBackup(id(el)),
        restoreBackup: el => restoreBackup(id(el)),
        deleteBackup: el => deleteBackup(id(el)),
        showCommandOutput: el => showCommandOutput(id(el), el.dataset.desc),
        copyEnrollmentKey: () => copyEnrollmentKey(),
        deleteSSHKey: el => deleteSSHKey(id(el)),
    };
    const changeActions = {
        updateCharts: () => updateCharts(),
        refreshCommandLogWithTimezone: () => refreshCommandLogWithTimezone(),
        saveAISettings: () => saveAISettings(),
    };
    document.addEventListener('click', function (e) {
        const el = e.target && e.target.closest ? e.target.closest('[data-fd-click]') : null;
        const fn = el && Object.prototype.hasOwnProperty.call(clickActions, el.dataset.fdClick) ? clickActions[el.dataset.fdClick] : null;
        if (fn) { fn(el, e); }
    });
    document.addEventListener('change', function (e) {
        const el = e.target && e.target.closest ? e.target.closest('[data-fd-change]') : null;
        const fn = el && Object.prototype.hasOwnProperty.call(changeActions, el.dataset.fdChange) ? changeActions[el.dataset.fdChange] : null;
        if (fn) { fn(el, e); }
    });
})();
</script>


                    </div><!-- End page container -->

<?php include __DIR__ . '/inc/footer.php'; ?>
