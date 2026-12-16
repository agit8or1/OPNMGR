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

$where_clause = "WHERE " . implode(" AND ", $where);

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

<link rel="stylesheet" href="/assets/css/pages/ai_reports.css?v=<?= rawurlencode(APP_VERSION) ?>">

<div class="page-header">
  <h1><?= $current_report ? 'Security report: ' . htmlspecialchars($current_report['firewall_name']) : 'AI security reports' ?></h1>
  <?php if ($current_report): ?>
  <div class="page-actions">
    <a href="?" class="btn btn-secondary back-link"><i class="fa fa-arrow-left me-2"></i> Back to Reports</a>
    <button type="button" class="btn btn-danger" data-delete-report="<?= (int)$current_report['id'] ?>" data-delete-report-event>
      <i class="fa fa-trash me-2"></i> Delete This Report
    </button>
  </div>
  <?php endif; ?>
  <p class="page-description"><?= $current_report ? 'Findings, score and recommendations from one AI review of this firewall.' : 'AI reviews of firewall configuration and logs. Run a scan from a firewall\'s details page.' ?></p>
</div>

<div class="reports-container">
    <input type="hidden" id="csrf_token" name="csrf" value="<?= csrf_token(); ?>">
    <?php if (!$current_report): ?>
        <!-- Reports List View -->
        <div class="reports-card">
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
                <label class="form-label mb-0" for="reportFirewallFilter">Filter by Firewall:</label>
                <select class="form-select mw-300" id="reportFirewallFilter" data-navigate-param="firewall_id">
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
                        <th scope="col">Firewall</th>
                        <th scope="col">Scan Date</th>
                        <th scope="col">Grade</th>
                        <th scope="col">Score</th>
                        <th scope="col">Risk Level</th>
                        <th scope="col">Findings</th>
                        <th scope="col">Provider</th>
                        <th scope="col">Duration</th>
                        <th scope="col">Actions</th>
                    </tr>
                </thead>
                <tbody>
                    <?php foreach ($all_reports as $report): ?>
                        <tr>
                            <td>
                                <strong><?= htmlspecialchars($report['firewall_name']) ?></strong><br>
                                <small class="text-muted"><?= htmlspecialchars($report['ip_address']) ?></small>
                            </td>
                            <td><?= date('Y-m-d H:i', strtotime($report['created_at'])) ?></td>
                            <td><span class="grade-badge grade-<?= htmlspecialchars((string)$report['overall_grade'], ENT_QUOTES) ?>"><?= htmlspecialchars($report['overall_grade']) ?></span></td>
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
                            <td><span class="risk-badge risk-<?= htmlspecialchars((string)$report['risk_level'], ENT_QUOTES) ?>"><?= htmlspecialchars(strtoupper((string)$report['risk_level'])) ?></span></td>
                            <td><?= $report['findings_count'] ?></td>
                            <td><?= htmlspecialchars(ucfirst($report['provider'])) ?></td>
                            <td><?= round($report['scan_duration'] / 1000, 1) ?>s</td>
                            <td class="text-nowrap">
                                <button type="button" class="btn btn-sm btn-primary" data-view-report="<?= (int)$report['id'] ?>" class="me-2">
                                    <i class="fa fa-eye me-1"></i> View
                                </button>
                                <button type="button" class="btn btn-sm btn-danger" data-delete-report="<?= (int)$report['id'] ?>" data-delete-report-event>
                                    <i class="fa fa-trash me-1"></i> Delete
                                </button>
                            </td>
                        </tr>
                    <?php endforeach; ?>
                    <?php if (empty($all_reports)): ?>
                        <tr>
                            <td colspan="9" class="reports-empty">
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
            <div class="report-detail">
                <!-- Sidebar with key metrics -->
                <div class="report-sidebar">
                    <h2 class="section-title">Report Summary</h2>
                    
                    <div class="text-center my-3">
                        <span class="grade-badge grade-xl grade-<?= htmlspecialchars((string)$current_report['overall_grade'], ENT_QUOTES) ?>">
                            <?= htmlspecialchars($current_report['overall_grade']) ?>
                        </span>
                    </div>
                    
                    <div class="my-3">
                        <div class="text-muted mb-1">Security Score</div>
                        <?php
                        $score = $current_report['security_score'];
                        $score_class = $score >= 90 ? 'score-90' : ($score >= 80 ? 'score-80' : ($score >= 70 ? 'score-70' : ($score >= 60 ? 'score-60' : 'score-low')));
                        ?>
                        <div class="score-bar score-bar-lg">
                            <div class="score-fill <?= $score_class ?>" style="width: <?= $score ?>%">
                                <?= $score ?>/100
                            </div>
                        </div>
                    </div>
                    
                    <div class="my-3">
                        <div class="text-muted mb-1">Risk Level</div>
                        <span class="risk-badge risk-lg risk-<?= htmlspecialchars((string)$current_report['risk_level'], ENT_QUOTES) ?>">
                            <?= htmlspecialchars(strtoupper((string)$current_report['risk_level'])) ?>
                        </span>
                    </div>
                    
                    <hr class="my-3">
                    
                    <!-- Grade Explanation -->
                    <div class="surface-sunken mb-3 text-sm">
                        <div class="fw-semibold mb-2">Grade Scale</div>
                        <div class="text-muted lh-lg">
                            <div><span class="text-success fw-semibold">A:</span> Excellent (90-100) - Well-configured</div>
                            <div><span class="text-warning fw-semibold">B:</span> Good (80-89) - Minor issues</div>
                            <div><span class="text-warning fw-semibold">C:</span> Fair (70-79) - Needs attention</div>
                            <div><span class="text-danger fw-semibold">D:</span> Poor (60-69) - Significant risk</div>
                            <div><span class="text-danger fw-semibold">F:</span> Failing (&lt;60) - Critical issues</div>
                        </div>
                    </div>
                    
                    <div class="text-sm text-muted report-meta">
                        <div><strong>Scan Date:</strong><br><?= date('F j, Y g:i A', strtotime($current_report['created_at'])) ?></div>
                        <div><strong>Provider:</strong><br><?= htmlspecialchars(ucfirst($current_report['provider'])) ?></div>
                        <div><strong>Model:</strong><br><?= htmlspecialchars($current_report['model']) ?></div>
                        <div><strong>Scan Type:</strong><br><?= ucwords(str_replace('_', ' ', $current_report['scan_type'])) ?></div>
                        <div><strong>Findings:</strong><br><?= count($report_findings) ?> issues detected</div>
                    </div>
                </div>
                
                <!-- Main content -->
                <div class="report-main">
                    <!-- Summary -->
                    <?php if ($current_report['summary']): ?>
                        <div class="section-title"><i class="fa fa-info-circle me-2"></i> Executive Summary</div>
                        <div class="report-prose">
                            <?= nl2br(htmlspecialchars(decodeReportField($current_report['summary']))) ?>
                        </div>
                    <?php endif; ?>
                    
                    <!-- Key Concerns -->
                    <?php if ($current_report['concerns']): ?>
                        <div class="section-title"><i class="fa fa-exclamation-triangle me-2"></i> Key Concerns</div>
                        <div class="report-prose">
                            <?= nl2br(htmlspecialchars(decodeReportField($current_report['concerns']))) ?>
                        </div>
                    <?php endif; ?>
                    
                    <!-- Configuration Findings -->
                    <?php if (!empty($config_findings)): ?>
                        <div class="section-title"><i class="fa fa-cog me-2"></i> Configuration Analysis</div>
                        <div class="text-muted mb-3">
                            Issues, warnings, and recommendations from firewall configuration analysis
                        </div>
                        <?php foreach ($config_findings as $finding): ?>
                            <div class="finding-card <?= htmlspecialchars((string)$finding['severity'], ENT_QUOTES) ?>">
                                <div class="d-flex justify-content-between align-items-start">
                                    <div class="finding-title"><?= htmlspecialchars($finding['title']) ?></div>
                                    <span class="severity-badge severity-<?= htmlspecialchars((string)$finding['severity'], ENT_QUOTES) ?>">
                                        <?= htmlspecialchars((string)$finding['severity'], ENT_QUOTES) ?>
                                    </span>
                                </div>
                                <?php if ($finding['category']): ?>
                                    <div class="finding-category">
                                        Category: <?= htmlspecialchars($finding['category']) ?>
                                    </div>
                                <?php endif; ?>
                                <div class="finding-description">
                                    <?= nl2br(htmlspecialchars($finding['description'])) ?>
                                </div>
                                <?php if ($finding['recommendation']): ?>
                                    <div class="finding-recommendation">
                                        <strong class="text-info">Recommendation:</strong><br>
                                        <?= nl2br(htmlspecialchars($finding['recommendation'])) ?>
                                    </div>
                                <?php endif; ?>
                                <?php if ($finding['affected_rules']): ?>
                                    <?php $cited = ai_format_affected_rules((string) $finding['affected_rules']); ?>
                                    <?php if ($cited): ?>
                                        <div class="callout-danger finding-cited">
                                            <strong class="text-danger">Affected rules and settings</strong>
                                            <ul>
                                                <?php foreach ($cited as $c): ?>
                                                    <li<?= $c['parsed'] ? '' : ' class="unparsed"' ?>>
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
                        <div class="section-title"><i class="fa fa-file-text me-2"></i> Log Analysis</div>
                        <div class="text-muted mb-3">
                            Security issues and concerns detected from firewall log analysis
                        </div>
                        <?php foreach ($log_findings as $finding): ?>
                            <div class="finding-card <?= htmlspecialchars((string)$finding['severity'], ENT_QUOTES) ?>">
                                <div class="d-flex justify-content-between align-items-start">
                                    <div class="finding-title"><?= htmlspecialchars($finding['title']) ?></div>
                                    <span class="severity-badge severity-<?= htmlspecialchars((string)$finding['severity'], ENT_QUOTES) ?>">
                                        <?= htmlspecialchars((string)$finding['severity'], ENT_QUOTES) ?>
                                    </span>
                                </div>
                                <?php if ($finding['category']): ?>
                                    <div class="finding-category">
                                        Category: <?= htmlspecialchars($finding['category']) ?>
                                    </div>
                                <?php endif; ?>
                                <div class="finding-description">
                                    <?= nl2br(htmlspecialchars($finding['description'])) ?>
                                </div>
                                <?php if ($finding['recommendation']): ?>
                                    <div class="finding-recommendation">
                                        <strong class="text-info">Recommendation:</strong><br>
                                        <?= nl2br(htmlspecialchars($finding['recommendation'])) ?>
                                    </div>
                                <?php endif; ?>
                                <?php if ($finding['affected_rules']): ?>
                                    <?php $cited = ai_format_affected_rules((string) $finding['affected_rules']); ?>
                                    <?php if ($cited): ?>
                                        <div class="callout-danger finding-cited">
                                            <strong class="text-danger">Affected rules and settings</strong>
                                            <ul>
                                                <?php foreach ($cited as $c): ?>
                                                    <li<?= $c['parsed'] ? '' : ' class="unparsed"' ?>>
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
                        <div class="section-title"><i class="fa fa-file-text me-2"></i> Log Analysis</div>
                        <div class="surface-sunken p-3 text-success">
                            <i class="fa fa-check-circle me-2"></i> No security issues detected in firewall logs. All logs analyzed and no suspicious activity found.
                        </div>
                    <?php endif; ?>

                    <!-- Show message if no findings at all -->
                    <?php if (empty($config_findings) && empty($log_findings)): ?>
                        <div class="section-title"><i class="fa fa-check-circle me-2"></i> Analysis Results</div>
                        <div class="surface-sunken p-3 text-success">
                            <i class="fa fa-shield-alt me-2"></i> No significant security issues detected. Firewall configuration appears to be well-secured.
                        </div>
                    <?php endif; ?>
                    
                    <!-- Recommendations -->
                    <?php if ($current_report['recommendations']): ?>
                        <div class="section-title"><i class="fa fa-lightbulb me-2"></i> Recommendations</div>
                        <div class="report-prose">
                            <?= nl2br(htmlspecialchars(decodeReportField($current_report['recommendations']))) ?>
                        </div>
                    <?php endif; ?>
                    <!-- Delete Report Action -->
                    <div class="report-actions">
                        <button type="button" class="btn btn-sm btn-danger btn-delete-report" data-delete-report="<?php echo (int)$current_report['id']; ?>">
                            <i class="fa fa-trash me-2"></i>Delete This Report
                        </button>
                    </div>

                    <script nonce="<?= csp_nonce() ?>">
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
                        <div class="report-prose">
                            <?= nl2br(htmlspecialchars(decodeReportField($current_report['improvements']))) ?>
                        </div>
                    <?php endif; ?>
                    
                    <!-- Full Report (Detailed Analysis) -->
                    <?php if ($current_report['full_report']): ?>
                        <div class="section-title"><i class="fa fa-file-text me-2"></i> Detailed Analysis Report</div>
                        <div class="surface-sunken report-full">
                            <?php
                            // Format the report for better readability
                            // The model's own text, which can repeat whatever the firewall's configuration and logs
                            // contained: escaped first, then the few markdown forms below are turned into tags.
                            $report = htmlspecialchars((string)$current_report['full_report'], ENT_QUOTES);

                            // Convert markdown-like headers to HTML
                            $report = preg_replace('/^### (.+)$/m', '<h4>$1</h4>', $report);
                            $report = preg_replace('/^## (.+)$/m', '<h3>$1</h3>', $report);
                            $report = preg_replace('/^# (.+)$/m', '<h2>$1</h2>', $report);

                            // Convert bullet points
                            $report = preg_replace('/^- (.+)$/m', '<li>$1</li>', $report);
                            $report = preg_replace('/^\* (.+)$/m', '<li>$1</li>', $report);

                            // Wrap consecutive <li> tags in <ul>
                            $report = preg_replace('/(<li[^>]*>.*?<\/li>\s*)+/s', '<ul>$0</ul>', $report);

                            // Bold text
                            $report = preg_replace('/\*\*(.+?)\*\*/', '<strong>$1</strong>', $report);

                            echo $report;
                            ?>
                        </div>
                    <?php endif; ?>
                </div>
            </div>
        </div>
    <?php endif; ?>
</div>

<script nonce="<?= csp_nonce() ?>">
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

// View and Delete buttons. The ones that used to pass the click event (data-delete-report-event) still do, so
// deleteReport() stops it exactly as before.
document.addEventListener('click', function (e) {
    const view = e.target.closest('[data-view-report]');
    if (view) {
        window.location.href = '?report_id=' + encodeURIComponent(view.dataset.viewReport);
        return;
    }
    const del = e.target.closest('[data-delete-report]');
    if (del) {
        deleteReport(Number(del.dataset.deleteReport), del.hasAttribute('data-delete-report-event') ? e : undefined);
    }
});
</script>

<?php include 'inc/footer.php'; ?>
