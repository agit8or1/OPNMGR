<?php
/**
 * Log Analysis Dashboard
 * View and manage firewall log analysis results
 */
header('Cache-Control: no-store, no-cache, must-revalidate, max-age=0');
header('Pragma: no-cache');
header('Expires: 0');

require_once __DIR__ . '/inc/bootstrap.php';
requireLogin();

$page_title = "Log Analysis";
include 'inc/header.php';

// The status text colours come from the design system (design-system.css section 3) in both themes.

// Get filter parameters
$firewall_filter = $_GET['firewall_id'] ?? null;
$threat_level = $_GET['threat_level'] ?? null;
$date_range = max(1, min(365, (int)($_GET['date_range'] ?? 7))); // days

// Build query
$query = "SELECT 
    lar.*,
    f.hostname as firewall_name,
    asr.overall_grade,
    asr.security_score,
    asr.scan_type,
    asr.created_at as scan_date
FROM log_analysis_results lar
JOIN ai_scan_reports asr ON lar.report_id = asr.id
JOIN firewalls f ON asr.firewall_id = f.id
WHERE asr.created_at >= DATE_SUB(NOW(), INTERVAL ? DAY)";

// Only firewalls inside the user's customer scope (inc/scope.php); this page
// checked nothing beyond sign-in before 3.82.0.
[$scopeWhere, $scopeParams] = scope_sql('f.customer_id');
$query .= " AND {$scopeWhere}";
$params = array_merge([$date_range], $scopeParams);

if ($firewall_filter) {
    $query .= " AND asr.firewall_id = ?";
    $params[] = $firewall_filter;
}

if ($threat_level) {
    $query .= " AND lar.threat_level = ?";
    $params[] = $threat_level;
}

$query .= " ORDER BY asr.created_at DESC";

$stmt = db()->prepare($query);
$stmt->execute($params);
$analyses = $stmt->fetchAll();

// Get statistics
$stats_query = "SELECT 
    COUNT(DISTINCT lar.id) as total_analyses,
    COUNT(DISTINCT asr.firewall_id) as firewalls_analyzed,
    SUM(lar.active_threats IS NOT NULL AND JSON_LENGTH(lar.active_threats) > 0) as total_threats,
    SUM(lar.blocked_attempts) as total_blocks,
    SUM(lar.failed_auth_attempts) as total_failed_auth,
    AVG(lar.anomaly_score) as avg_anomaly_score
FROM log_analysis_results lar
JOIN ai_scan_reports asr ON lar.report_id = asr.id
JOIN firewalls f ON asr.firewall_id = f.id
WHERE asr.created_at >= DATE_SUB(NOW(), INTERVAL ? DAY) AND {$scopeWhere}";

$stats_stmt = db()->prepare($stats_query);
$stats_stmt->execute(array_merge([$date_range], $scopeParams));
$stats = $stats_stmt->fetch();

// Get threat level breakdown
$threat_breakdown = db()->prepare("
    SELECT threat_level, COUNT(*) as count
    FROM log_analysis_results lar
    JOIN ai_scan_reports asr ON lar.report_id = asr.id
    JOIN firewalls f ON asr.firewall_id = f.id
    WHERE asr.created_at >= DATE_SUB(NOW(), INTERVAL ? DAY) AND {$scopeWhere}
    GROUP BY threat_level
");
$threat_breakdown->execute(array_merge([$date_range], $scopeParams));
$threat_levels = $threat_breakdown->fetchAll();

// Get firewall list for filter
$fwList = db()->prepare("SELECT id, hostname FROM firewalls f WHERE {$scopeWhere} ORDER BY hostname");
$fwList->execute($scopeParams);
$firewalls = $fwList->fetchAll();
?>

<div class="container-fluid mt-4">
    <div class="page-header">
        <h1>Log analysis</h1>
        <p class="page-description">Threat detection and log monitoring from the AI log analysis of each firewall.</p>
    </div>

    <!-- Statistics Cards -->
    <div class="row mb-4">
        <div class="col-md-2">
            <div class="card border-primary">
                <div class="card-body text-center">
                    <h2 class="h5 text-muted">Total Analyses</h2>
                    <div class="h2 text-primary"><?php echo number_format($stats['total_analyses'] ?? 0); ?></div>
                </div>
            </div>
        </div>
        <div class="col-md-2">
            <div class="card border-info">
                <div class="card-body text-center">
                    <h2 class="h5 text-muted">Firewalls</h2>
                    <div class="h2 text-info"><?php echo number_format($stats['firewalls_analyzed'] ?? 0); ?></div>
                </div>
            </div>
        </div>
        <div class="col-md-2">
            <div class="card border-danger">
                <div class="card-body text-center">
                    <h2 class="h5 text-muted">Active Threats</h2>
                    <div class="h2 text-danger"><?php echo number_format($stats['total_threats'] ?? 0); ?></div>
                </div>
            </div>
        </div>
        <div class="col-md-2">
            <div class="card border-warning">
                <div class="card-body text-center">
                    <h2 class="h5 text-muted">Blocked Attempts</h2>
                    <div class="h2 text-warning"><?php echo number_format($stats['total_blocks'] ?? 0); ?></div>
                </div>
            </div>
        </div>
        <div class="col-md-2">
            <div class="card border-secondary">
                <div class="card-body text-center">
                    <h2 class="h5 text-muted">Failed Auth</h2>
                    <div class="h2 text-secondary"><?php echo number_format($stats['total_failed_auth'] ?? 0); ?></div>
                </div>
            </div>
        </div>
        <div class="col-md-2">
            <div class="card border-dark">
                <div class="card-body text-center">
                    <h2 class="h5 text-muted">Anomaly Score</h2>
                    <div class="h2"><?php echo number_format($stats['avg_anomaly_score'] ?? 0); ?></div>
                </div>
            </div>
        </div>
    </div>

    <!-- Threat Level Breakdown -->
    <div class="row mb-4">
        <div class="col-md-12">
            <div class="card">
                <div class="card-header">
                    <i class="fas fa-exclamation-triangle"></i> Threat Level Distribution
                </div>
                <div class="card-body">
                    <div class="row text-center">
                        <?php
                        $threat_colors = [
                            'none' => 'success',
                            'low' => 'info',
                            'medium' => 'warning',
                            'high' => 'danger',
                            'critical' => 'danger'
                        ];
                        
                        $threat_counts = array_fill_keys(['none', 'low', 'medium', 'high', 'critical'], 0);
                        foreach ($threat_levels as $level) {
                            $threat_counts[$level['threat_level']] = $level['count'];
                        }
                        
                        foreach ($threat_counts as $level => $count):
                            $color = $threat_colors[$level];
                        ?>
                        <div class="col">
                            <div class="status-badge tone-<?php echo $color; ?> p-3 w-100 text-md justify-content-center">
                                <div><?php echo strtoupper($level); ?></div>
                                <div class="text-xl fw-bold"><?php echo $count; ?></div>
                            </div>
                        </div>
                        <?php endforeach; ?>
                    </div>
                </div>
            </div>
        </div>
    </div>

    <!-- Filters -->
    <div class="row mb-3">
        <div class="col-md-12">
            <div class="card">
                <div class="card-body">
                    <form method="GET" class="form-inline">
                        <label class="mr-2">Filter:</label>
                        <select aria-label="Filter" name="firewall_id" class="form-control mr-2">
                            <option value="">All Firewalls</option>
                            <?php foreach ($firewalls as $fw): ?>
                                <option value="<?php echo $fw['id']; ?>" <?php echo $firewall_filter == $fw['id'] ? 'selected' : ''; ?>>
                                    <?php echo htmlspecialchars($fw['hostname']); ?>
                                </option>
                            <?php endforeach; ?>
                        </select>
                        
                        <select name="threat_level" class="form-control mr-2" aria-label="Threat level">
                            <option value="">All Threat Levels</option>
                            <option value="critical" <?php echo $threat_level == 'critical' ? 'selected' : ''; ?>>Critical</option>
                            <option value="high" <?php echo $threat_level == 'high' ? 'selected' : ''; ?>>High</option>
                            <option value="medium" <?php echo $threat_level == 'medium' ? 'selected' : ''; ?>>Medium</option>
                            <option value="low" <?php echo $threat_level == 'low' ? 'selected' : ''; ?>>Low</option>
                            <option value="none" <?php echo $threat_level == 'none' ? 'selected' : ''; ?>>None</option>
                        </select>
                        
                        <select name="date_range" class="form-control mr-2" aria-label="Date range">
                            <option value="1" <?php echo $date_range == '1' ? 'selected' : ''; ?>>Last 24 Hours</option>
                            <option value="7" <?php echo $date_range == '7' ? 'selected' : ''; ?>>Last 7 Days</option>
                            <option value="30" <?php echo $date_range == '30' ? 'selected' : ''; ?>>Last 30 Days</option>
                            <option value="90" <?php echo $date_range == '90' ? 'selected' : ''; ?>>Last 90 Days</option>
                        </select>
                        
                        <button type="submit" class="btn btn-primary mr-2">Apply</button>
                        <a href="log_analysis.php" class="btn btn-secondary">Reset</a>
                    </form>
                </div>
            </div>
        </div>
    </div>

    <!-- Analysis Results -->
    <div class="row">
        <div class="col-md-12">
            <div class="card">
                <div class="card-header bg-primary">
                    <i class="fas fa-list"></i> Recent Log Analyses (<?php echo count($analyses); ?>)
                </div>
                <div class="card-body p-0">
                    <?php if (empty($analyses)): ?>
                        <div class="p-4 text-center text-muted">
                            <i class="fas fa-info-circle fa-3x mb-3"></i>
                            <p>No log analyses found for the selected filters.</p>
                            <p>Run an AI scan with "config_with_logs" option to analyze firewall logs.</p>
                        </div>
                    <?php else: ?>
                        <div class="table-responsive">
                            <table class="table table-hover mb-0">
                                <thead class="thead-light">
                                    <tr>
                                        <th scope="col">Firewall</th>
                                        <th scope="col">Log Type</th>
                                        <th scope="col">Scan Date</th>
                                        <th scope="col">Lines Analyzed</th>
                                        <th scope="col">Threat Level</th>
                                        <th scope="col">Threats</th>
                                        <th scope="col">Blocked</th>
                                        <th scope="col">Failed Auth</th>
                                        <th scope="col">Anomaly Score</th>
                                        <th scope="col">Grade</th>
                                        <th scope="col">Actions</th>
                                    </tr>
                                </thead>
                                <tbody>
                                    <?php foreach ($analyses as $analysis): 
                                        $threat_color = $threat_colors[$analysis['threat_level']];
                                        $active_threats = json_decode($analysis['active_threats'], true) ?? [];
                                        $threat_count = count($active_threats);
                                    ?>
                                    <tr>
                                        <td><strong><?php echo htmlspecialchars($analysis['firewall_name']); ?></strong></td>
                                        <td><span class="status-badge tone-neutral"><?php echo strtoupper($analysis['log_type']); ?></span></td>
                                        <td><?php echo date('M d, Y H:i', strtotime($analysis['scan_date'])); ?></td>
                                        <td><?php echo number_format($analysis['lines_analyzed']); ?></td>
                                        <td><span class="status-badge tone-<?php echo $threat_color; ?>"><?php echo strtoupper($analysis['threat_level']); ?></span></td>
                                        <td><?php echo $threat_count; ?></td>
                                        <td><?php echo number_format($analysis['blocked_attempts']); ?></td>
                                        <td><?php echo number_format($analysis['failed_auth_attempts']); ?></td>
                                        <td><?php echo $analysis['anomaly_score']; ?></td>
                                        <td><span class="status-badge tone-info"><?php echo $analysis['overall_grade']; ?></span></td>
                                        <td>
                                            <a href="ai_reports.php?report_id=<?php echo $analysis['report_id']; ?>" class="btn btn-sm btn-primary">
                                                <i class="fas fa-eye"></i> View Report
                                            </a>
                                            <a href="threat_details.php?analysis_id=<?php echo $analysis['id']; ?>" class="btn btn-sm btn-warning">
                                                <i class="fas fa-shield-alt"></i> Threats
                                            </a>
                                        </td>
                                    </tr>
                                    <?php endforeach; ?>
                                </tbody>
                            </table>
                        </div>
                    <?php endif; ?>
                </div>
            </div>
        </div>
    </div>
</div>

<?php include 'inc/footer.php'; ?>
