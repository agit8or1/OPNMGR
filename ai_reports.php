<?php
require_once __DIR__ . '/inc/ai_redaction.php';
// AI Security Reports
header('Cache-Control: no-store, no-cache, must-revalidate, max-age=0');
header('Pragma: no-cache');
header('Expires: 0');
require_once __DIR__ . '/inc/bootstrap.php';
requireLogin();

// Function to decode serialized array data
function decodeReportField($value) {
    if (empty($value)) return '';
    if ($value === 'Array') return '';
    if (is_string($value) && strpos($value, 'a:') === 0) {
        // allowed_classes => false so only arrays and scalars can come back.
        // These values originate in AI provider responses; without this an
        // attacker-influenced payload could instantiate arbitrary classes.
        $decoded = @unserialize($value, ['allowed_classes' => false]);
        if (is_array($decoded)) {
            return implode("\n• ", array_filter($decoded));
        }
    }
    return $value;
}

$page_title = "AI Security Reports";
include 'inc/header.php';

$firewall_id = $_GET['firewall_id'] ?? null;
$report_id = $_GET['report_id'] ?? null;

// Get firewall list for filter
// Only firewalls inside the user's customer scope (inc/scope.php); this page
// checked nothing beyond sign-in before 3.82.0.
[$scopeWhere, $scopeParams] = scope_sql('f.customer_id');
$fwList = db()->prepare("SELECT id, hostname FROM firewalls f WHERE {$scopeWhere} ORDER BY hostname ASC");
$fwList->execute($scopeParams);
$firewalls = $fwList->fetchAll();

// Build query
$where = [$scopeWhere];
$params = $scopeParams;

if ($firewall_id) {
    $where[] = "r.firewall_id = ?";
    $params[] = $firewall_id;
}

$where_clause = !empty($where) ? "WHERE " . implode(" AND ", $where) : "";

// Get all reports
$reports = db()->prepare("
    SELECT r.*, f.hostname as firewall_name, f.ip_address,
           (SELECT COUNT(*) FROM ai_scan_findings WHERE report_id = r.id) as findings_count
    FROM ai_scan_reports r
    JOIN firewalls f ON r.firewall_id = f.id
    {$where_clause}
    ORDER BY r.created_at DESC
    LIMIT 50
");
$reports->execute($params);
$all_reports = $reports->fetchAll();

// Get specific report if requested
$current_report = null;
$report_findings = [];
if ($report_id) {
    $stmt = db()->prepare("
        SELECT r.*, f.hostname as firewall_name, f.ip_address
        FROM ai_scan_reports r
        JOIN firewalls f ON r.firewall_id = f.id
        WHERE r.id = ? AND {$scopeWhere}
    ");
    $stmt->execute(array_merge([$report_id], $scopeParams));
    $current_report = $stmt->fetch();
    
    if ($current_report) {
        // Fetch findings grouped by source
        $stmt = db()->prepare("SELECT * FROM ai_scan_findings WHERE report_id = ? AND source = 'config' ORDER BY FIELD(severity, 'critical', 'high', 'medium', 'low', 'info')");
        $stmt->execute([$report_id]);
        $config_findings = $stmt->fetchAll();

        $stmt = db()->prepare("SELECT * FROM ai_scan_findings WHERE report_id = ? AND source = 'logs' ORDER BY FIELD(severity, 'critical', 'high', 'medium', 'low', 'info')");
        $stmt->execute([$report_id]);
        $log_findings = $stmt->fetchAll();

        $report_findings = array_merge($config_findings, $log_findings);  // For backward compatibility
    }
}

// Get statistics
$stats = db()->prepare("
    SELECT 
        COUNT(*) as total_scans,
        AVG(r.security_score) as avg_score,
        SUM(CASE WHEN r.risk_level = 'critical' THEN 1 ELSE 0 END) as critical_count,
        SUM(CASE WHEN r.risk_level = 'high' THEN 1 ELSE 0 END) as high_count,
        SUM(CASE WHEN r.risk_level = 'medium' THEN 1 ELSE 0 END) as medium_count,
        SUM(CASE WHEN r.risk_level = 'low' THEN 1 ELSE 0 END) as low_count
    FROM ai_scan_reports r
    JOIN firewalls f ON f.id = r.firewall_id
    WHERE {$scopeWhere}
");
$stats->execute($scopeParams);
$stats = $stats->fetch();
?>

<style>
.reports-container {
    max-width: 1600px;
    margin: 30px auto;
    padding: 0 20px;
}
.reports-card {
    background: var(--bg-elevated);
    border-radius: 8px;
    padding: 25px;
    margin-bottom: 25px;
    box-shadow: 0 2px 8px rgba(0,0,0,0.3);
    border: 1px solid var(--border);
}
.reports-card h2 {
    color: var(--accent);
    border-bottom: 3px solid var(--accent);
    padding-bottom: 10px;
    margin-bottom: 20px;
}
.stats-grid {
    display: grid;
    grid-template-columns: repeat(auto-fit, minmax(200px, 1fr));
    gap: 20px;
    margin-bottom: 30px;
}
.stat-box {
    background: var(--bg-surface);
    padding: 20px;
    border-radius: 6px;
    border-left: 4px solid var(--accent);
}
.stat-box.critical { border-left-color: var(--cs-color-status-danger-graphic); }
.stat-box.high { border-left-color: var(--cs-color-status-warning-graphic); }
.stat-box.medium { border-left-color: var(--cs-color-status-warning-graphic); }
.stat-box.low { border-left-color: var(--cs-color-status-success-graphic); }
.stat-number {
    font-size: 32px;
    font-weight: bold;
    color: var(--accent);
    margin: 10px 0;
}
.stat-label {
    color: var(--text-muted);
    font-size: 14px;
    text-transform: uppercase;
}
.reports-table {
    width: 100%;
    margin-top: 15px;
}
.reports-table th {
    background: var(--bg-surface);
    color: var(--accent);
    padding: 12px;
    text-align: left;
    border-bottom: 2px solid var(--accent);
    font-size: 14px;
}
.reports-table td {
    padding: 12px;
    border-bottom: 1px solid var(--border);
    font-size: 14px;
}
.reports-table tr:hover {
    background: var(--bg-elevated);
    cursor: pointer;
}
.grade-badge {
    display: inline-block;
    padding: 6px 16px;
    border-radius: 20px;
    font-size: 18px;
    font-weight: bold;
    min-width: 50px;
    text-align: center;
}
.grade-A, .grade-A\+ { background: var(--cs-color-status-success-subtle); color: var(--cs-color-status-success-text); }
.grade-B { background: var(--cs-color-status-info-subtle); color: var(--cs-color-status-info-text); }
.grade-C { background: var(--cs-color-status-warning-subtle); color: var(--cs-color-status-warning-text); }
.grade-D { background: var(--cs-color-status-warning-subtle); color: var(--cs-color-status-warning-text); }
.grade-F { background: var(--cs-color-status-danger-subtle); color: var(--cs-color-status-danger-text); }
.risk-badge {
    display: inline-block;
    padding: 4px 12px;
    border-radius: 12px;
    font-size: 12px;
    font-weight: 600;
}
.risk-low { background: var(--cs-color-status-success-subtle); color: var(--cs-color-status-success-text); }
.risk-medium { background: var(--cs-color-status-warning-subtle); color: var(--cs-color-status-warning-text); }
.risk-high { background: var(--cs-color-status-warning-subtle); color: var(--cs-color-status-warning-text); }
.risk-critical { background: var(--cs-color-status-danger-subtle); color: var(--cs-color-status-danger-text); }
.severity-badge {
    display: inline-block;
    padding: 3px 10px;
    border-radius: 10px;
    font-size: 12px;
    font-weight: 600;
    text-transform: uppercase;
}
.severity-info { background: var(--cs-color-status-info-subtle); color: var(--cs-color-status-info-text); }
.severity-low { background: var(--cs-color-status-success-subtle); color: var(--cs-color-status-success-text); }
.severity-medium { background: var(--cs-color-status-warning-subtle); color: var(--cs-color-status-warning-text); }
.severity-high { background: var(--cs-color-status-warning-subtle); color: var(--cs-color-status-warning-text); }
.severity-critical { background: var(--cs-color-status-danger-subtle); color: var(--cs-color-status-danger-text); }
.score-bar {
    width: 100%;
    height: 30px;
    background: var(--bg-surface);
    border-radius: 15px;
    overflow: hidden;
    position: relative;
    margin: 10px 0;
}
.score-fill {
    height: 100%;
    border-radius: 15px;
    transition: width 0.5s;
    display: flex;
    align-items: center;
    justify-content: center;
    font-weight: bold;
    color: var(--cs-color-text-primary);
}
.score-90 { background: linear-gradient(90deg, var(--cs-color-status-success-subtle), var(--cs-color-status-success-subtle)); }
.score-80 { background: linear-gradient(90deg, var(--cs-color-status-info-subtle), var(--cs-color-status-info-subtle)); }
.score-70 { background: linear-gradient(90deg, var(--cs-color-status-warning-subtle), var(--cs-color-status-warning-subtle)); }
.score-60 { background: linear-gradient(90deg, var(--cs-color-status-warning-subtle), var(--cs-color-status-warning-subtle)); }
.score-low { background: linear-gradient(90deg, var(--cs-color-status-danger-subtle), var(--cs-color-status-danger-subtle)); }
.report-detail {
    display: grid;
    grid-template-columns: 1fr 2fr;
    gap: 25px;
}
.report-sidebar {
    background: var(--bg-surface);
    padding: 20px;
    border-radius: 8px;
    border: 1px solid var(--border);
}
.report-main {
    background: var(--bg-surface);
    padding: 25px;
    border-radius: 8px;
    border: 1px solid var(--border);
}
.section-title {
    color: var(--cs-color-status-success-text);
    font-size: 18px;
    margin: 25px 0 15px 0;
    padding-bottom: 8px;
    border-bottom: 2px solid var(--border);
}
.finding-card {
    background: var(--bg-elevated);
    padding: 15px;
    margin-bottom: 15px;
    border-radius: 6px;
    border-left: 4px solid var(--cs-color-status-info-graphic);
}
.finding-card.critical { border-left-color: var(--cs-color-status-danger-graphic); }
.finding-card.high { border-left-color: var(--cs-color-status-warning-graphic); }
.finding-card.medium { border-left-color: var(--cs-color-status-warning-graphic); }
.finding-card.low { border-left-color: var(--cs-color-status-success-graphic); }
.finding-title {
    color: var(--accent);
    font-weight: 600;
    margin-bottom: 8px;
    font-size: 15px;
}
.finding-description {
    color: var(--text-muted);
    margin-bottom: 10px;
    font-size: 14px;
    line-height: 1.5;
}
.finding-recommendation {
    background: var(--cs-color-status-info-subtle);
    padding: 10px;
    border-radius: 4px;
    margin-top: 10px;
    font-size: 13px;
}
.btn {
    padding: 10px 20px;
    border-radius: 4px;
    border: none;
    cursor: pointer;
    font-size: 14px;
    transition: all 0.3s;
    text-decoration: none;
    display: inline-block;
}
.btn-primary {
    background: linear-gradient(135deg, var(--cs-color-status-info-subtle) 0%, var(--cs-color-status-pending-subtle) 100%);
    color: var(--cs-color-status-info-text);
}
.btn-primary:hover {
    transform: translateY(-2px);
    box-shadow: 0 4px 12px rgba(102, 126, 234, 0.4);
}
.filter-bar {
    display: flex;
    gap: 15px;
    margin-bottom: 20px;
    align-items: center;
}
.form-control {
    padding: 10px;
    background: var(--input-bg);
    border: 1px solid var(--border);
    border-radius: 4px;
    color: var(--text-primary);
    font-size: 14px;
}
.back-link {
    color: var(--accent);
    text-decoration: none;
    font-size: 14px;
}
.back-link:hover {
    color: var(--cs-color-status-info-text);
}
.finding-card { background: var(--bg-elevated); padding: 20px; margin-bottom: 20px; border-radius: 8px; border-left: 5px solid var(--accent); box-shadow: 0 2px 4px rgba(0,0,0,0.2); transition: box-shadow 0.3s; } .finding-card:hover { box-shadow: 0 4px 8px rgba(0,0,0,0.3); } .finding-card.critical { border-left-color: var(--cs-color-status-danger-graphic); background: var(--cs-color-status-danger-subtle); } .finding-card.high { border-left-color: var(--cs-color-status-warning-graphic); background: var(--cs-color-status-warning-subtle); } .finding-card.medium { border-left-color: var(--cs-color-status-warning-graphic); background: var(--cs-color-status-warning-subtle); } .finding-card.low { border-left-color: var(--cs-color-status-success-graphic); background: var(--cs-color-status-success-subtle); } .finding-title { color: var(--accent); font-weight: 600; margin-bottom: 12px; font-size: 16px; } .finding-description { color: var(--text-muted); margin-bottom: 12px; font-size: 14px; line-height: 1.6; } .finding-category { color: var(--cs-color-status-success-text); font-size: 12px; margin-bottom: 10px; padding: 4px 8px; background: var(--cs-color-status-success-subtle); border-radius: 3px; display: inline-block; } .finding-recommendation { background: var(--cs-color-status-info-subtle); padding: 12px; border-radius: 4px; margin-top: 12px; font-size: 13px; color: var(--text-muted); border-left: 3px solid var(--accent); line-height: 1.5; } .finding-affected-rules { background: var(--bg-surface); padding: 12px; border-radius: 4px; margin-top: 12px; border-left: 3px solid var(--cs-color-status-danger-graphic); font-family: "Courier New", monospace; font-size: 12px; color: var(--text-primary); line-height: 1.4; overflow-x: auto; } .finding-affected-rules strong { color: var(--cs-color-status-danger-text); display: block; margin-bottom: 8px; } .report-actions { display: flex; gap: 10px; margin-top: 20px; padding-top: 20px; border-top: 1px solid var(--border); } .btn-delete-report { background: var(--cs-color-status-danger-subtle); color: var(--cs-color-status-danger-text); padding: 8px 16px; border-radius: 4px; border: none; cursor: pointer; font-size: 13px; transition: all 0.3s; } .btn-delete-report:hover { background: var(--cs-color-status-danger-subtle); transform: translateY(-1px); box-shadow: 0 2px 6px rgba(231, 76, 60, 0.3); }

/* Proper formatted CSS below */

.finding-card {
    background: var(--bg-elevated);
    padding: 20px;
    margin-bottom: 20px;
    border-radius: 8px;
    border-left: 5px solid var(--accent);
    box-shadow: 0 2px 4px rgba(0,0,0,0.2);
}
.finding-card.critical { border-left-color: var(--cs-color-status-danger-graphic); background: var(--cs-color-status-danger-subtle); }
.finding-card.high { border-left-color: var(--cs-color-status-warning-graphic); background: var(--cs-color-status-warning-subtle); }
.finding-card.medium { border-left-color: var(--cs-color-status-warning-graphic); background: var(--cs-color-status-warning-subtle); }
.finding-card.low { border-left-color: var(--cs-color-status-success-graphic); background: var(--cs-color-status-success-subtle); }

.finding-description {
    color: var(--text-muted);
    margin-bottom: 12px;
    font-size: 14px;
    line-height: 1.6;
}

.finding-affected-rules {
    background: var(--bg-surface);
    padding: 12px;
    border-radius: 4px;
    margin-top: 12px;
    border-left: 3px solid var(--cs-color-status-danger-graphic);
    font-family: 'Courier New', monospace;
    font-size: 12px;
    color: var(--text-primary);
    line-height: 1.4;
}

.report-actions {
    display: flex;
    gap: 10px;
    margin-top: 20px;
    padding-top: 20px;
    border-top: 1px solid var(--border);
}

.btn-delete-report {
    background: var(--cs-color-status-danger-subtle);
    color: var(--cs-color-status-danger-text);
    padding: 8px 16px;
    border-radius: 4px;
    border: none;
    cursor: pointer;
    font-size: 13px;
}

.btn-delete-report:hover {
    background: var(--cs-color-status-danger-subtle);
}

</style>

<div class="reports-container">
    <input type="hidden" id="csrf_token" name="csrf" value="<?= csrf_token(); ?>">
    <?php if (!$current_report): ?>
        <!-- Reports List View -->
        <div class="reports-card">
            <h2><i class="fa fa-chart-line me-2"></i> AI Security Reports</h2>
            
            <!-- Statistics -->
            <div class="stats-grid">
                <div class="stat-box">
                    <div class="stat-label">Total Scans</div>
                    <div class="stat-number"><?= $stats['total_scans'] ?? 0 ?></div>
                </div>
                <div class="stat-box">
                    <div class="stat-label">Average Score</div>
                    <div class="stat-number"><?= round($stats['avg_score'] ?? 0) ?></div>
                </div>
                <div class="stat-box critical">
                    <div class="stat-label">Critical Risk</div>
                    <div class="stat-number"><?= $stats['critical_count'] ?? 0 ?></div>
                </div>
                <div class="stat-box high">
                    <div class="stat-label">High Risk</div>
                    <div class="stat-number"><?= $stats['high_count'] ?? 0 ?></div>
                </div>
                <div class="stat-box medium">
                    <div class="stat-label">Medium Risk</div>
                    <div class="stat-number"><?= $stats['medium_count'] ?? 0 ?></div>
                </div>
                <div class="stat-box low">
                    <div class="stat-label">Low Risk</div>
                    <div class="stat-number"><?= $stats['low_count'] ?? 0 ?></div>
                </div>
            </div>
            
            <!-- Filters -->
            <div class="filter-bar">
                <label style="color: var(--cs-color-status-success-text);">Filter by Firewall:</label>
                <select class="form-control" style="max-width: 300px;" onchange="window.location.href='?firewall_id='+this.value">
                    <option value="">All Firewalls</option>
                    <?php foreach ($firewalls as $fw): ?>
                        <option value="<?= $fw['id'] ?>" <?= $firewall_id == $fw['id'] ? 'selected' : '' ?>>
                            <?= htmlspecialchars($fw['hostname']) ?>
                        </option>
                    <?php endforeach; ?>
                </select>
                <?php if ($firewall_id): ?>
                    <a href="?" class="btn btn-primary">Clear Filter</a>
                <?php endif; ?>
            </div>
            
            <!-- Reports Table -->
            <table class="reports-table">
                <thead>
                    <tr>
                        <th>Firewall</th>
                        <th>Scan Date</th>
                        <th>Grade</th>
                        <th>Score</th>
                        <th>Risk Level</th>
                        <th>Findings</th>
                        <th>Provider</th>
                        <th>Duration</th>
                        <th>Actions</th>
                    </tr>
                </thead>
                <tbody>
                    <?php foreach ($all_reports as $report): ?>
                        <tr>
                            <td>
                                <strong><?= htmlspecialchars($report['firewall_name']) ?></strong><br>
                                <small style="color: var(--cs-color-text-muted);"><?= htmlspecialchars($report['ip_address']) ?></small>
                            </td>
                            <td><?= date('Y-m-d H:i', strtotime($report['created_at'])) ?></td>
                            <td><span class="grade-badge grade-<?= $report['overall_grade'] ?>"><?= htmlspecialchars($report['overall_grade']) ?></span></td>
                            <td>
                                <?php
                                $score = $report['security_score'];
                                $score_class = $score >= 90 ? 'score-90' : ($score >= 80 ? 'score-80' : ($score >= 70 ? 'score-70' : ($score >= 60 ? 'score-60' : 'score-low')));
                                ?>
                                <div class="score-bar">
                                    <div class="score-fill <?= $score_class ?>" style="width: <?= $score ?>%">
                                        <?= $score ?>
                                    </div>
                                </div>
                            </td>
                            <td><span class="risk-badge risk-<?= $report['risk_level'] ?>"><?= strtoupper($report['risk_level']) ?></span></td>
                            <td><?= $report['findings_count'] ?></td>
                            <td><?= htmlspecialchars(ucfirst($report['provider'])) ?></td>
                            <td><?= round($report['scan_duration'] / 1000, 1) ?>s</td>
                            <td>
                            <td>
                                <button class="btn btn-sm btn-primary" onclick="window.location.href='?report_id=<?= $report['id'] ?>'" style="margin-right: 8px;">
                                    <i class="fa fa-eye me-1"></i> View
                                </button>
                                <button class="btn btn-sm btn-danger" onclick="deleteReport(<?= $report['id'] ?>, event)">
                                    <i class="fa fa-trash me-1"></i> Delete
                                </button>
                            </td>
                            </td>
                        </tr>
                    <?php endforeach; ?>
                    <?php if (empty($all_reports)): ?>
                        <tr>
                            <td colspan="8" style="text-align: center; color: var(--cs-color-text-muted); padding: 30px;">
                                No scan reports found. Configure AI providers and run scans from firewall detail pages.
                            </td>
                        </tr>
                    <?php endif; ?>
                </tbody>
            </table>
        </div>
        
    <?php else: ?>
        <!-- Report Detail View -->
        <div class="reports-card">
            <div style="margin-bottom: 20px; display: flex; justify-content: space-between; align-items: center;">
                <a href="?" class="back-link"><i class="fa fa-arrow-left me-2"></i> Back to Reports</a>
                <button class="btn btn-sm btn-danger" onclick="deleteReport(<?= $current_report['id'] ?>, event)">
                    <i class="fa fa-trash me-2"></i> Delete This Report
                </button>
            </div>
            
            <h2><i class="fa fa-file-alt me-2"></i> Security Report: <?= htmlspecialchars($current_report['firewall_name']) ?></h2>
            
            <div class="report-detail">
                <!-- Sidebar with key metrics -->
                <div class="report-sidebar">
                    <h3 style="color: var(--cs-color-status-info-text); margin-top: 0;">Report Summary</h3>
                    
                    <div style="text-align: center; margin: 20px 0;">
                        <span class="grade-badge grade-<?= $current_report['overall_grade'] ?>" style="font-size: 48px; padding: 20px 30px;">
                            <?= htmlspecialchars($current_report['overall_grade']) ?>
                        </span>
                    </div>
                    
                    <div style="margin: 20px 0;">
                        <div style="color: var(--cs-color-text-muted); margin-bottom: 5px;">Security Score</div>
                        <?php
                        $score = $current_report['security_score'];
                        $score_class = $score >= 90 ? 'score-90' : ($score >= 80 ? 'score-80' : ($score >= 70 ? 'score-70' : ($score >= 60 ? 'score-60' : 'score-low')));
                        ?>
                        <div class="score-bar" style="height: 40px;">
                            <div class="score-fill <?= $score_class ?>" style="width: <?= $score ?>%; font-size: 18px;">
                                <?= $score ?>/100
                            </div>
                        </div>
                    </div>
                    
                    <div style="margin: 20px 0;">
                        <div style="color: var(--cs-color-text-muted); margin-bottom: 5px;">Risk Level</div>
                        <span class="risk-badge risk-<?= $current_report['risk_level'] ?>" style="font-size: 16px; padding: 8px 16px;">
                            <?= strtoupper($current_report['risk_level']) ?>
                        </span>
                    </div>
                    
                    <hr style="border-color: var(--cs-color-border-subtle); margin: 20px 0;">
                    
                    <!-- Grade Explanation -->
                    <div style="background: var(--cs-color-bg-sunken); padding: 15px; border-radius: 6px; margin-bottom: 20px; font-size: 13px;">
                        <div style="color: var(--cs-color-status-success-text); font-weight: 600; margin-bottom: 10px;">Grade Scale</div>
                        <div style="color: var(--cs-color-text-muted); line-height: 1.8;">
                            <div><span style="color: var(--cs-color-status-success-text); font-weight: 600;">A:</span> Excellent (90-100) - Well-configured</div>
                            <div><span style="color: var(--cs-color-status-warning-text); font-weight: 600;">B:</span> Good (80-89) - Minor issues</div>
                            <div><span style="color: var(--cs-color-status-warning-text); font-weight: 600;">C:</span> Fair (70-79) - Needs attention</div>
                            <div><span style="color: var(--cs-color-status-danger-text); font-weight: 600;">D:</span> Poor (60-69) - Significant risk</div>
                            <div><span style="color: var(--cs-color-status-danger-text); font-weight: 600;">F:</span> Failing (&lt;60) - Critical issues</div>
                        </div>
                    </div>
                    
                    <div style="font-size: 13px; color: var(--cs-color-text-muted);">
                        <div style="margin: 10px 0;"><strong>Scan Date:</strong><br><?= date('F j, Y g:i A', strtotime($current_report['created_at'])) ?></div>
                        <div style="margin: 10px 0;"><strong>Provider:</strong><br><?= htmlspecialchars(ucfirst($current_report['provider'])) ?></div>
                        <div style="margin: 10px 0;"><strong>Model:</strong><br><?= htmlspecialchars($current_report['model']) ?></div>
                        <div style="margin: 10px 0;"><strong>Scan Type:</strong><br><?= ucwords(str_replace('_', ' ', $current_report['scan_type'])) ?></div>
                        <div style="margin: 10px 0;"><strong>Findings:</strong><br><?= count($report_findings) ?> issues detected</div>
                    </div>
                </div>
                
                <!-- Main content -->
                <div class="report-main">
                    <!-- Summary -->
                    <?php if ($current_report['summary']): ?>
                        <div class="section-title"><i class="fa fa-info-circle me-2"></i> Executive Summary</div>
                        <div style="color: var(--cs-color-text-primary); line-height: 1.6; margin-bottom: 20px;">
                            <?= nl2br(htmlspecialchars(decodeReportField($current_report['summary']))) ?>
                        </div>
                    <?php endif; ?>
                    
                    <!-- Key Concerns -->
                    <?php if ($current_report['concerns']): ?>
                        <div class="section-title"><i class="fa fa-exclamation-triangle me-2"></i> Key Concerns</div>
                        <div style="color: var(--cs-color-text-primary); line-height: 1.6; margin-bottom: 20px;">
                            <?= nl2br(htmlspecialchars(decodeReportField($current_report['concerns']))) ?>
                        </div>
                    <?php endif; ?>
                    
                    <!-- Configuration Findings -->
                    <?php if (!empty($config_findings)): ?>
                        <div class="section-title"><i class="fa fa-cog me-2"></i> Configuration Analysis</div>
                        <div style="color: var(--cs-color-text-muted); margin-bottom: 15px; font-size: 14px;">
                            Issues, warnings, and recommendations from firewall configuration analysis
                        </div>
                        <?php foreach ($config_findings as $finding): ?>
                            <div class="finding-card <?= $finding['severity'] ?>">
                                <div style="display: flex; justify-content: space-between; align-items: start;">
                                    <div class="finding-title"><?= htmlspecialchars($finding['title']) ?></div>
                                    <span class="severity-badge severity-<?= $finding['severity'] ?>">
                                        <?= $finding['severity'] ?>
                                    </span>
                                </div>
                                <?php if ($finding['category']): ?>
                                    <div style="color: var(--cs-color-status-success-text); font-size: 12px; margin-bottom: 8px;">
                                        Category: <?= htmlspecialchars($finding['category']) ?>
                                    </div>
                                <?php endif; ?>
                                <div class="finding-description">
                                    <?= nl2br(htmlspecialchars($finding['description'])) ?>
                                </div>
                                <?php if ($finding['recommendation']): ?>
                                    <div class="finding-recommendation">
                                        <strong style="color: var(--cs-color-status-info-text);">Recommendation:</strong><br>
                                        <?= nl2br(htmlspecialchars($finding['recommendation'])) ?>
                                    </div>
                                <?php endif; ?>
                                <?php if ($finding['affected_rules']): ?>
                                    <?php $cited = ai_format_affected_rules((string) $finding['affected_rules']); ?>
                                    <?php if ($cited): ?>
                                        <div style="margin-top: 12px; padding: 10px 12px; background: var(--cs-color-bg-sunken); border-left: 3px solid var(--cs-color-status-danger-graphic); border-radius: 4px;">
                                            <strong style="color: var(--cs-color-status-danger-text);">Affected rules and settings</strong>
                                            <ul style="margin: 8px 0 0 0; padding-left: 18px; font-family: ui-monospace, 'Courier New', monospace; font-size: 12px; color: var(--cs-color-text-primary); line-height: 1.7;">
                                                <?php foreach ($cited as $c): ?>
                                                    <li style="margin-bottom: 2px;<?= $c['parsed'] ? '' : 'color:var(--cs-color-text-muted);word-break:break-all;' ?>">
                                                        <?= htmlspecialchars($c['text']) ?>
                                                    </li>
                                                <?php endforeach; ?>
                                            </ul>
                                        </div>
                                    <?php endif; ?>
                                <?php endif; ?>
                            </div>
                        <?php endforeach; ?>
                    <?php endif; ?>

                    <!-- Log Analysis Findings -->
                    <?php if (!empty($log_findings)): ?>
                        <div class="section-title" style="margin-top: 30px;"><i class="fa fa-file-text me-2"></i> Log Analysis</div>
                        <div style="color: var(--cs-color-text-muted); margin-bottom: 15px; font-size: 14px;">
                            Security issues and concerns detected from firewall log analysis
                        </div>
                        <?php foreach ($log_findings as $finding): ?>
                            <div class="finding-card <?= $finding['severity'] ?>">
                                <div style="display: flex; justify-content: space-between; align-items: start;">
                                    <div class="finding-title"><?= htmlspecialchars($finding['title']) ?></div>
                                    <span class="severity-badge severity-<?= $finding['severity'] ?>">
                                        <?= $finding['severity'] ?>
                                    </span>
                                </div>
                                <?php if ($finding['category']): ?>
                                    <div style="color: var(--cs-color-status-success-text); font-size: 12px; margin-bottom: 8px;">
                                        Category: <?= htmlspecialchars($finding['category']) ?>
                                    </div>
                                <?php endif; ?>
                                <div class="finding-description">
                                    <?= nl2br(htmlspecialchars($finding['description'])) ?>
                                </div>
                                <?php if ($finding['recommendation']): ?>
                                    <div class="finding-recommendation">
                                        <strong style="color: var(--cs-color-status-info-text);">Recommendation:</strong><br>
                                        <?= nl2br(htmlspecialchars($finding['recommendation'])) ?>
                                    </div>
                                <?php endif; ?>
                                <?php if ($finding['affected_rules']): ?>
                                    <?php $cited = ai_format_affected_rules((string) $finding['affected_rules']); ?>
                                    <?php if ($cited): ?>
                                        <div style="margin-top: 12px; padding: 10px 12px; background: var(--cs-color-bg-sunken); border-left: 3px solid var(--cs-color-status-danger-graphic); border-radius: 4px;">
                                            <strong style="color: var(--cs-color-status-danger-text);">Affected rules and settings</strong>
                                            <ul style="margin: 8px 0 0 0; padding-left: 18px; font-family: ui-monospace, 'Courier New', monospace; font-size: 12px; color: var(--cs-color-text-primary); line-height: 1.7;">
                                                <?php foreach ($cited as $c): ?>
                                                    <li style="margin-bottom: 2px;<?= $c['parsed'] ? '' : 'color:var(--cs-color-text-muted);word-break:break-all;' ?>">
                                                        <?= htmlspecialchars($c['text']) ?>
                                                    </li>
                                                <?php endforeach; ?>
                                            </ul>
                                        </div>
                                    <?php endif; ?>
                                <?php endif; ?>
                            </div>
                        <?php endforeach; ?>
                    <?php elseif ($current_report['scan_type'] === 'config_with_logs'): ?>
                        <div class="section-title" style="margin-top: 30px;"><i class="fa fa-file-text me-2"></i> Log Analysis</div>
                        <div style="padding: 20px; background: var(--cs-color-bg-sunken); border-radius: 6px; border: 1px solid var(--cs-color-border-subtle); color: var(--cs-color-status-success-text);">
                            <i class="fa fa-check-circle me-2"></i> No security issues detected in firewall logs. All logs analyzed and no suspicious activity found.
                        </div>
                    <?php endif; ?>

                    <!-- Show message if no findings at all -->
                    <?php if (empty($config_findings) && empty($log_findings)): ?>
                        <div class="section-title"><i class="fa fa-check-circle me-2"></i> Analysis Results</div>
                        <div style="padding: 20px; background: var(--cs-color-bg-sunken); border-radius: 6px; border: 1px solid var(--cs-color-border-subtle); color: var(--cs-color-status-success-text);">
                            <i class="fa fa-shield-alt me-2"></i> No significant security issues detected. Firewall configuration appears to be well-secured.
                        </div>
                    <?php endif; ?>
                    
                    <!-- Recommendations -->
                    <?php if ($current_report['recommendations']): ?>
                        <div class="section-title"><i class="fa fa-lightbulb me-2"></i> Recommendations</div>
                        <div style="color: var(--cs-color-text-primary); line-height: 1.6; margin-bottom: 20px;">
                            <?= nl2br(htmlspecialchars(decodeReportField($current_report['recommendations']))) ?>
                        </div>
                    <?php endif; ?>
                    <!-- Delete Report Action -->
                    <div class="report-actions">
                        <button class="btn-delete-report" onclick="deleteReport(<?php echo $current_report['id']; ?>)">
                            <i class="fa fa-trash me-2"></i>Delete This Report
                        </button>
                    </div>

                    <script>
                    async function deleteReport(reportId) {
                        if (!(await opnmgrConfirm('Are you sure you want to delete this report? This cannot be undone.'))) {
                            return;
                        }
                        
                        const formData = new FormData();
                        formData.append('report_id', reportId);
                        formData.append('csrf', document.getElementById('csrf_token').value);
                        
                        fetch('/api/delete_ai_report.php', {
                            method: 'POST',
                            body: formData
                        })
                        .then(response => response.json())
                        .then(data => {
                            if (data.success) {
                                alert('Report deleted successfully');
                                window.location.href = '/ai_reports.php';
                            } else {
                                alert('Error: ' + (data.error || 'Unknown error'));
                            }
                        })
                        .catch(error => {
                            console.error('Delete error:', error);
                            alert('Failed to delete report: ' + error.message);
                        });
                    }
                    </script>
                    
                    <!-- Improvements -->
                    <?php if ($current_report['improvements']): ?>
                        <div class="section-title"><i class="fa fa-arrow-up me-2"></i> Improvement Opportunities</div>
                        <div style="color: var(--cs-color-text-primary); line-height: 1.6; margin-bottom: 20px;">
                            <?= nl2br(htmlspecialchars(decodeReportField($current_report['improvements']))) ?>
                        </div>
                    <?php endif; ?>
                    
                    <!-- Full Report (Detailed Analysis) -->
                    <?php if ($current_report['full_report']): ?>
                        <div class="section-title"><i class="fa fa-file-text me-2"></i> Detailed Analysis Report</div>
                        <div style="background: var(--cs-color-bg-sunken); padding: 20px; border-radius: 6px; border: 1px solid var(--cs-color-border-subtle); font-size: 14px; color: var(--cs-color-text-primary); max-height: 600px; overflow-y: auto; line-height: 1.6; white-space: pre-wrap; word-wrap: break-word;">
                            <?php
                            // Format the report for better readability
                            $report = $current_report['full_report'];

                            // Convert markdown-like headers to HTML
                            $report = preg_replace('/^### (.+)$/m', '<h4 style="color: var(--cs-color-status-success-text); margin-top: 20px; margin-bottom: 10px;">$1</h4>', $report);
                            $report = preg_replace('/^## (.+)$/m', '<h3 style="color: var(--cs-color-status-info-text); margin-top: 25px; margin-bottom: 15px; border-bottom: 2px solid var(--cs-color-border-subtle); padding-bottom: 8px;">$1</h3>', $report);
                            $report = preg_replace('/^# (.+)$/m', '<h2 style="color: var(--cs-color-status-warning-text); margin-top: 30px; margin-bottom: 20px;">$1</h2>', $report);

                            // Convert bullet points
                            $report = preg_replace('/^- (.+)$/m', '<li style="margin-left: 20px; margin-bottom: 8px;">$1</li>', $report);
                            $report = preg_replace('/^\* (.+)$/m', '<li style="margin-left: 20px; margin-bottom: 8px;">$1</li>', $report);

                            // Wrap consecutive <li> tags in <ul>
                            $report = preg_replace('/(<li[^>]*>.*?<\/li>\s*)+/s', '<ul style="margin-bottom: 15px;">$0</ul>', $report);

                            // Bold text
                            $report = preg_replace('/\*\*(.+?)\*\*/', '<strong style="color: var(--cs-color-text-primary);">$1</strong>', $report);

                            echo $report;
                            ?>
                        </div>
                    <?php endif; ?>
                </div>
            </div>
        </div>
    <?php endif; ?>
</div>

<script>
async function deleteReport(reportId, event) {
    if (event) {
        event.preventDefault();
        event.stopPropagation();
    }
    
    if (!(await opnmgrConfirm('Are you sure you want to delete this report? This action cannot be undone.'))) {
        return;
    }
    
    const formData = new FormData();
    formData.append('report_id', reportId);
    
    const csrfEl = document.getElementById('csrf_token');
    if (csrfEl) {
        formData.append('csrf', csrfEl.value);
    } else {
        console.warn('CSRF token not found');
    }
    
    fetch('/api/delete_ai_report.php', {
        method: 'POST',
        body: formData
    })
    .then(response => response.json())
    .then(data => {
        if (data.success) {
            alert('Report deleted successfully');
            window.location.href = '?';
        } else {
            alert('Error: ' + (data.error || 'Unknown error'));
        }
    })
    .catch(error => {
        console.error('Delete error:', error);
        alert('Failed to delete report: ' + error.message);
    });
}
</script>

<?php include 'inc/footer.php'; ?>
