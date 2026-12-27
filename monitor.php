<?php
require_once __DIR__ . '/inc/bootstrap.php';
requireLogin();

header('Content-Type: text/html; charset=UTF-8');
// The strict script policy of inc/csp.php (a per-request nonce, no 'unsafe-inline'): this page does not use
// inc/header.php, which sends it for the application shell. The inline script in inc/head_assets.php carries the nonce.
require_once __DIR__ . '/inc/csp.php';
csp_send_strict();
?>
<!DOCTYPE html>
<html lang="en">
<head>
    <title>OPNsense Health Monitor</title>
    <meta charset="utf-8">
    <meta name="viewport" content="width=device-width, initial-scale=1">
    <?php require __DIR__ . '/inc/head_assets.php'; ?>
    <link rel="stylesheet" href="/assets/css/pages/monitor.css?v=<?= rawurlencode(APP_VERSION) ?>">
</head>
<body class="monitor-page">
    <main class="container">
        <div class="header">
            <h1>🔥 OPNsense Health Monitor</h1>
            <div data-autoreload-note></div>
            <p>Current time: <?php echo date('Y-m-d H:i:s'); ?> UTC</p>
        </div>

        <?php
        try {
            [$scope_where, $scope_params] = scope_sql('customer_id');
            $stmt = db()->prepare("SELECT id, hostname, wan_ip, lan_ip, agent_version, version, last_checkin, status FROM firewalls WHERE {$scope_where} ORDER BY hostname");
            $stmt->execute($scope_params);
            $firewalls = $stmt->fetchAll(PDO::FETCH_ASSOC);

            if (empty($firewalls)) {
                echo '<div class="firewall"><p>No firewalls found in the system.</p></div>';
            } else {
                foreach ($firewalls as $fw) {
                    $lastCheckin = $fw['last_checkin'];
                    $minutesAgo = $lastCheckin ? round((time() - strtotime($lastCheckin)) / 60) : 999;
                    
                    $statusClass = 'offline';
                    $statusText = '🔴 Offline';
                    
                    if ($minutesAgo <= 5) {
                        $statusClass = 'online';
                        $statusText = '🟢 Online';
                    } elseif ($minutesAgo <= 15) {
                        $statusClass = 'warning';
                        $statusText = '🟡 Warning';
                    }
                    
                    $timeAgo = $minutesAgo < 60 ? "{$minutesAgo} min ago" : round($minutesAgo/60) . " hr ago";
                    if ($minutesAgo < 1) $timeAgo = "Just now";
                    if ($minutesAgo > 1440) $timeAgo = round($minutesAgo/1440) . " days ago";
                    
                    echo "<div class='firewall {$statusClass}'>";
                    echo "<h2 class=\"h3\">" . htmlspecialchars($fw['hostname'] ?: 'Unknown') . "</h2>";
                    echo "<div class='info'>Status: <span class='status {$statusClass}'>{$statusText}</span></div>";
                    echo "<div class='info'>Agent: " . htmlspecialchars($fw['agent_version'] ?: 'Unknown') . "</div>";
                    echo "<div class='info'>Last Checkin: {$timeAgo}</div>";
                    echo "<div class='info'>WAN IP: " . htmlspecialchars($fw['wan_ip'] ?: 'Unknown') . "</div>";
                    echo "<div class='info'>LAN IP: " . htmlspecialchars($fw['lan_ip'] ?: 'Unknown') . "</div>";
                    echo "<div class='info'>OPNsense: " . htmlspecialchars($fw['version'] ?: 'Unknown') . "</div>";
                    echo "</div>";
                }
                
                // Summary
                $total = count($firewalls);
                $online = 0;
                $offline = 0;
                foreach ($firewalls as $fw) {
                    $minutesAgo = $fw['last_checkin'] ? round((time() - strtotime($fw['last_checkin'])) / 60) : 999;
                    if ($minutesAgo <= 5) $online++;
                    elseif ($minutesAgo > 15) $offline++;
                }
                
                echo "<div class='firewall'>";
                echo "<h2 class=\"h3\">📊 System Summary</h2>";
                echo "<div class='info'>Total Firewalls: {$total}</div>";
                echo "<div class='info'>Online: <span class='online'>{$online}</span></div>";
                echo "<div class='info'>Offline: <span class='offline'>{$offline}</span></div>";
                echo "</div>";
            }
        } catch (Exception $e) {
            error_log("monitor.php error: " . $e->getMessage());
            echo "<div class='firewall'><p>An internal error occurred.</p></div>";
        }
        ?>
        
        <div class="firewall">
            <h2 class="h3">🔗 Quick Links</h2>
            <div class="info"><a class="quick-link" href="/system_status.php">JSON API Status</a></div>
            <div class="info"><a class="quick-link" href="/">Main Dashboard</a></div>
        </div>
    </main>
    <script nonce="<?= htmlspecialchars(csp_nonce()) ?>">opnmgrAutoReload(30000);</script>
</body>
</html>