<?php
// Administration > Nginx Logs
require_once __DIR__ . '/inc/bootstrap.php';
requireAdmin();

$logType = $_GET['type'] ?? 'error';
$lines = (int)($_GET['lines'] ?? 100);
$search = $_GET['search'] ?? '';

// Validate log type
$allowedLogs = [
    'error' => '/var/log/nginx/error.log',
    'access' => '/var/log/nginx/access.log',
    'tunnel_cleanup' => '/var/log/opnsense/tunnel_cleanup.log',
    'nginx_cleanup' => '/var/log/opnsense/nginx_cleanup.log'
];

if (!isset($allowedLogs[$logType])) {
    $logType = 'error';
}

$logFile = $allowedLogs[$logType];

// Handle download BEFORE any output
if (isset($_GET['download']) && file_exists($logFile)) {
    header('Content-Type: text/plain');
    header('Content-Disposition: attachment; filename="' . basename($logFile) . '"');
    header('Content-Length: ' . filesize($logFile));
    readfile($logFile);
    exit;
}

// Handle clear BEFORE any output (POST only with CSRF token)
if ($_SERVER['REQUEST_METHOD'] === 'POST' && isset($_POST['clear']) && file_exists($logFile)) {
    if (csrf_verify($_POST['csrf_token'] ?? '')) {
        shell_exec('sudo /usr/local/sbin/opnmgr-nginx-wrapper truncate-nginx-log ' . escapeshellarg($logFile));
    }
    header('Location: ?type=' . $logType);
    exit;
}

// Now include header and continue with page output
require_once 'inc/header.php';
$logContent = '';
$logSize = 0;
$lastModified = '';

if (file_exists($logFile)) {
    $logSize = filesize($logFile);
    $lastModified = date('Y-m-d H:i:s', filemtime($logFile));
    
    // Read last N lines
    $command = "tail -n {$lines} " . escapeshellarg($logFile);
    
    // Add search filter if specified
    if (!empty($search)) {
        $command .= " | grep -i " . escapeshellarg($search);
    }
    
    $logContent = shell_exec($command . " 2>&1");
    
    if (empty($logContent)) {
        $logContent = "No matching entries found.";
    }
} else {
    $logContent = "Log file not found: {$logFile}";
}
?>

<link rel="stylesheet" href="/assets/css/pages/nginx_logs.css?v=<?= rawurlencode(APP_VERSION) ?>">

<div class="page-header">
    <h1>Nginx logs</h1>
    <p class="page-description">View and search nginx and tunnel management logs.</p>
</div>

<div class="card-dark">
    <div class="row mb-3">
        <div class="col-md-3">
            <label class="form-label">Log Type</label>
            <select aria-label="Log Type" class="form-control" data-nav-prefix="?type=" data-nav-suffix="<?php echo htmlspecialchars('&lines=' . $lines . '&search=' . urlencode($search), ENT_QUOTES); ?>">
                <option value="error" <?php echo $logType === 'error' ? 'selected' : ''; ?>>Nginx Error Log</option>
                <option value="access" <?php echo $logType === 'access' ? 'selected' : ''; ?>>Nginx Access Log</option>
                <option value="tunnel_cleanup" <?php echo $logType === 'tunnel_cleanup' ? 'selected' : ''; ?>>Tunnel Cleanup Log</option>
                <option value="nginx_cleanup" <?php echo $logType === 'nginx_cleanup' ? 'selected' : ''; ?>>Nginx Cleanup Log</option>
            </select>
        </div>
        
        <div class="col-md-2">
            <label class="form-label">Lines to Show</label>
            <select aria-label="Lines to Show" class="form-control" data-nav-prefix="<?php echo htmlspecialchars('?type=' . $logType . '&lines=', ENT_QUOTES); ?>" data-nav-suffix="<?php echo htmlspecialchars('&search=' . urlencode($search), ENT_QUOTES); ?>">
                <option value="50" <?php echo $lines === 50 ? 'selected' : ''; ?>>50</option>
                <option value="100" <?php echo $lines === 100 ? 'selected' : ''; ?>>100</option>
                <option value="200" <?php echo $lines === 200 ? 'selected' : ''; ?>>200</option>
                <option value="500" <?php echo $lines === 500 ? 'selected' : ''; ?>>500</option>
                <option value="1000" <?php echo $lines === 1000 ? 'selected' : ''; ?>>1000</option>
            </select>
        </div>
        
        <div class="col-md-5">
            <label class="form-label">Search Filter</label>
            <form method="GET" class="input-group">
                <input type="hidden" name="type" value="<?php echo $logType; ?>">
                <input type="hidden" name="lines" value="<?php echo $lines; ?>">
                <input type="text" name="search" class="form-control" placeholder="Search logs..." value="<?php echo htmlspecialchars($search); ?>">
                <button type="submit" class="btn btn-primary" aria-label="Search logs" title="Search"><i class="fa fa-search" aria-hidden="true"></i></button>
                <?php if (!empty($search)): ?>
                    <a href="?type=<?php echo $logType; ?>&lines=<?php echo $lines; ?>" class="btn btn-secondary"><i class="fa fa-times"></i> Clear</a>
                <?php endif; ?>
            </form>
        </div>
        
        <div class="col-md-2 d-flex align-items-end">
            <button type="button" class="btn btn-success w-100" id="nginxLogRefresh">
                <i class="fa fa-sync-alt me-2"></i> Refresh
            </button>
        </div>
    </div>
    
    <div class="log-stats">
        <div class="row text-center">
            <div class="col-md-4">
                <strong>File:</strong> 
                <span><?php echo basename($logFile); ?></span>
            </div>
            <div class="col-md-4">
                <strong>Size:</strong> 
                <span><?php echo round($logSize / 1024 / 1024, 2); ?> MB</span>
            </div>
            <div class="col-md-4">
                <strong>Last Modified:</strong> 
                <span><?php echo $lastModified; ?></span>
            </div>
        </div>
    </div>
    
    <div class="log-viewer" id="logViewerContainer" tabindex="0" role="region" aria-label="Log entries">
        <table class="table table-sm">
            <thead>
                <tr>
                    <th scope="col" class="col-time">Timestamp</th>
                    <th scope="col" class="col-level">Level</th>
                    <th scope="col">Message</th>
                </tr>
            </thead>
            <tbody id="logTableBody">
<?php
// Parse nginx error logs and format them
$lines = array_filter(explode("\n", $logContent));
foreach (array_slice($lines, -200) as $line) {
    if (empty($line)) continue;
    
    // Parse nginx error log format: 2025/10/27 01:02:00 [error] PID: message
    preg_match('/^(\d{4}\/\d{2}\/\d{2}\s+\d{2}:\d{2}:\d{2})\s+\[(\w+)\]\s+(.*)$/', $line, $matches);
    
    if ($matches) {
        $timestamp = str_replace('/', '-', $matches[1]);
        $level = $matches[2];
        $message = $matches[3];
        
        // Parse the message to extract key info
        if (preg_match('/^\*\d+\s+(.+?),\s+client:\s+(.+?),\s+server:\s+(.+?),\s+request:\s+"(.+?)"\s*,(.*)$/i', $message, $msg_parts)) {
            $error_msg = $msg_parts[1];
            $client = $msg_parts[2];
            $server = $msg_parts[3];
            $request = $msg_parts[4];
            
            $tone = ($level === 'error') ? 'is-error' : (($level === 'warn') ? 'is-warn' : 'is-info');

            echo "<tr class='log-row $tone'>";
            echo "<td class='log-time'>$timestamp</td>";
            echo "<td class='log-level $tone'>$level</td>";
            echo "<td>";
            echo "<div class='mb-1'><strong>Error:</strong> " . htmlspecialchars(substr($error_msg, 0, 80)) . (strlen($error_msg) > 80 ? '...' : '') . "</div>";
            echo "<small class='log-detail'>Client: " . htmlspecialchars($client) . " | Request: " . htmlspecialchars(substr($request, 0, 60)) . (strlen($request) > 60 ? '...' : '') . "</small>";
            echo "</td>";
            echo "</tr>";
        } else {
            // Fallback for lines that don't match the pattern
            $tone = ($level === 'error') ? 'is-error' : (($level === 'warn') ? 'is-warn' : 'is-info');
            echo "<tr class='log-row is-plain'>";
            echo "<td class='log-time'>$timestamp</td>";
            echo "<td class='log-level $tone'>$level</td>";
            echo "<td>" . htmlspecialchars(substr($message, 0, 150)) . (strlen($message) > 150 ? '...' : '') . "</td>";
            echo "</tr>";
        }
    }
}
?>
            </tbody>
        </table>
    </div>
    
    <script nonce="<?= csp_nonce() ?>">
    // Auto-scroll to bottom
    document.getElementById('logViewerContainer').scrollTop = document.getElementById('logViewerContainer').scrollHeight;
    </script>
    
    <div class="mt-3">
        <button class="btn btn-warning" data-confirm="Download full log file?" id="nginxLogDownload" data-href="<?php echo htmlspecialchars('?type=' . $logType . '&download=1', ENT_QUOTES); ?>">
            <i class="fa fa-download me-2"></i> Download Full Log
        </button>
        
        <form method="POST" class="d-inline" data-confirm="Are you sure you want to clear this log file? This cannot be undone!">
            <input type="hidden" name="clear" value="1">
            <input type="hidden" name="csrf_token" value="<?php echo csrf_token(); ?>">
            <button type="submit" class="btn btn-danger">
                <i class="fa fa-trash me-2"></i> Clear Log
            </button>
        </form>
    </div>
</div>

<script nonce="<?= csp_nonce() ?>">
// Wired here, not with onchange=/onclick=: the strict Content-Security-Policy runs no inline handlers.
document.querySelectorAll('select[data-nav-prefix]').forEach(function(sel) {
    sel.addEventListener('change', function() {
        window.location.href = this.dataset.navPrefix + this.value + this.dataset.navSuffix;
    });
});
document.getElementById('nginxLogRefresh').addEventListener('click', function() { location.reload(); });
// After confirm.js has asked (it re-clicks the button once the answer is yes).
document.getElementById('nginxLogDownload').addEventListener('click', function() { window.location.href = this.dataset.href; });
</script>

<?php require_once 'inc/footer.php'; ?>
