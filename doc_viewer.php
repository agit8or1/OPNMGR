<?php
/**
 * Universal Documentation Viewer
 * Loads and displays documentation pages from database
 */
require_once __DIR__ . '/inc/bootstrap.php';
require_once __DIR__ . '/inc/documentation_helper.php';
require_once __DIR__ . '/vendor/autoload.php';
requireLogin();

// Get page key from URL parameter
$pageKey = $_GET['page'] ?? 'documentation';

// Validate page key (prevent SQL injection even though we use prepared statements)
if (!preg_match('/^[a-z_]+$/', $pageKey)) {
    $pageKey = 'documentation';
}

// Load page data
$page = getDocumentationPage($pageKey);

if (!$page) {
    // Fallback if page not found
    $page = [
        'title' => 'Page Not Found',
        'content' => '<div class="alert alert-danger"><i class="fas fa-exclamation-triangle me-2"></i>The requested documentation page could not be found.</div>',
        'category' => 'general'
    ];
}

$page_title = $page['title'];
include __DIR__ . '/inc/header.php';
?>
<link rel="stylesheet" href="/assets/css/pages/doc_viewer.css?v=<?= rawurlencode(APP_VERSION) ?>">

<?php
// The layout reserved a col-md-3 for inc/sidebar.php, which has been disabled
// for some time - its entire body is a display:none div. An empty quarter-width
// column still occupies its quarter, so every documentation page rendered in the
// right three-quarters of the window and read as pushed to one side.
//
// Centred with a readable measure instead. Documentation set to the full width
// of a wide monitor is its own kind of unreadable.
?>
<div class="container-fluid">
    <div class="row justify-content-center">
        <div class="col-12 doc-measure">
            <?php
            // Icon based on category
            $icon = match($page['category']) {
                'general' => 'fa-info-circle',
                'user' => 'fa-book',
                'development' => 'fa-code',
                default => 'fa-file-alt'
            };
            ?>
            <div class="page-header"><h1><i class="fas <?= $icon ?> me-2" aria-hidden="true"></i><?= htmlspecialchars($page['title']) ?></h1></div>
            <?php // Theme tokens rather than a fixed palette: the card follows the light and dark themes. ?>
            <div class="card">
                <div class="card-body">
                    <?php
                    // Additional data for specific pages
                    if ($pageKey === 'about') {
                        // Include version info and stats for About page
                        $versionInfo = getVersionInfo();
                        $systemHealthData = getSystemHealth();
                        
                        // Calculate health score and color
                        $activeAgentCount = 0;
                        $totalFirewalls = 0;
                        $healthScore = 0;
                        $healthColor = 'danger';
                        
                        // Check if database connection is available
                        try { $dbReady = (bool)db(); } catch (Exception $e) { $dbReady = false; }
                        if ($dbReady) {
                            try {
                                $stmt = db()->query("SELECT COUNT(*) FROM firewalls");
                                $totalFirewalls = $stmt->fetchColumn();
                                
                                $stmt = db()->query("SELECT COUNT(*) FROM firewalls WHERE status = 'online' AND last_checkin > DATE_SUB(NOW(), INTERVAL 5 MINUTE)");
                                $activeAgentCount = $stmt->fetchColumn();
                                
                                // Calculate health percentage
                                $healthScore = ($totalFirewalls > 0) ? ($activeAgentCount / $totalFirewalls) * 100 : 0;
                            } catch (PDOException $e) {
                                error_log('Health score calculation failed: ' . $e->getMessage());
                                $healthScore = 0;
                            }
                        }
                        
                        // Determine health color based on score
                        $healthColor = $healthScore >= 90 ? 'success' : ($healthScore >= 70 ? 'warning' : 'danger');
                        
                        $systemHealth = [
                            'color' => $healthColor,
                            'score' => $healthScore
                        ];
                        
                        $firewall_count = $totalFirewalls;
                        $active_agents = $activeAgentCount;
                        ?>
                        
                        <!-- Version Information Card -->
                        <div class="row mb-4">
                            <div class="col-md-6">
                                <div class="card border-primary">
                                    <div class="card-body">
                                        <h5 class="card-title text-primary"><i class="fas fa-code-branch me-2"></i>Application Versions</h5>
                                        <table class="table table-sm table-dark mb-0">
                                            <tr>
                                                <th scope="row" width="40%">Application</th>
                                                <td>
                                                    <span class="status-badge tone-success"><?= $versionInfo['app']['version'] ?></span>
                                                    <small class="text-secondary ms-2"><?= $versionInfo['app']['codename'] ?></small>
                                                </td>
                                            </tr>
                                            <tr>
                                                <th scope="row">Release Date</th>
                                                <td><?= $versionInfo['app']['date'] ?></td>
                                            </tr>
                                            <tr>
                                                <th scope="row">Agent Version</th>
                                                <td>
                                                    <span class="status-badge tone-info"><?= $versionInfo['agent']['version'] ?? 'N/A' ?></span>
                                                    <small class="text-secondary ms-2">(Released: <?= $versionInfo['agent']['date'] ?? 'N/A' ?>)</small>
                                                </td>
                                            </tr>
                                            <tr>
                                                <th scope="row">Agent Min Supported</th>
                                                <td><?= $versionInfo['agent']['min_supported'] ?? 'N/A' ?></td>
                                            </tr>
                                            <tr>
                                                <th scope="row">Tunnel Proxy</th>
                                                <td><span class="status-badge tone-info"><?= $versionInfo['tunnel_proxy']['version'] ?? 'N/A' ?></span></td>
                                            </tr>
                                            <tr>
                                                <th scope="row">Database Schema</th>
                                                <td><span class="status-badge tone-neutral"><?= $versionInfo['database']['version'] ?? 'N/A' ?></span></td>
                                            </tr>
                                            <tr>
                                                <th scope="row">API Version</th>
                                                <td><span class="status-badge tone-neutral"><?= $versionInfo['api']['version'] ?? 'N/A' ?></span></td>
                                            </tr>
                                        </table>

                                        <h6 class="card-subtitle mt-3 mb-2 text-primary"><i class="fas fa-code me-2"></i>Dependencies</h6>
                                        <table class="table table-sm table-dark mb-0">
                                            <tr>
                                                <th scope="row" width="40%">PHP Version</th>
                                                <td>
                                                    <span class="status-badge tone-info"><?= $versionInfo['dependencies']['php_current'] ?? PHP_VERSION ?></span>
                                                    <small class="text-secondary ms-2">(Min: <?= $versionInfo['dependencies']['php_min'] ?? '8.0' ?>)</small>
                                                </td>
                                            </tr>
                                            <tr>
                                                <th scope="row">Bootstrap</th>
                                                <td><?= $versionInfo['dependencies']['bootstrap'] ?? '5.3.3' ?></td>
                                            </tr>
                                            <tr>
                                                <th scope="row">jQuery</th>
                                                <td><?= $versionInfo['dependencies']['jquery'] ?? '3.7.0' ?></td>
                                            </tr>
                                        </table>
                                    </div>
                                </div>
                            </div>
                            <div class="col-md-6">
                                <div class="card border-success">
                                    <div class="card-body">
                                        <h5 class="card-title text-success"><i class="fas fa-chart-line me-2"></i>System Status</h5>
                                        <table class="table table-sm table-dark mb-0">
                                            <tr>
                                                <th scope="row" width="40%">Total Firewalls</th>
                                                <td><span class="status-badge tone-info"><?= $firewall_count ?></span></td>
                                            </tr>
                                            <tr>
                                                <th scope="row">Active Agents</th>
                                                <td><span class="status-badge tone-success"><?= $active_agents ?></span></td>
                                            </tr>
                                            <tr>
                                                <th scope="row">Health Score</th>
                                                <td>
                                                    <span class="status-badge tone-<?= $systemHealth['color'] ?>">
                                                        <?= number_format($systemHealth['score'], 1) ?>%
                                                    </span>
                                                </td>
                                            </tr>
                                        </table>
                                    </div>
                                </div>
                            </div>
                        </div>
                        
                        <hr class="my-4">
                        <?php
                    }
                    ?>
                    
                    <!-- Main Documentation Content -->
                    <div class="documentation-content">
                        <?php
                        // Markdown to HTML through an allowlist (inc/documentation_helper.php): no script, handlers
                        // or javascript: URLs, whatever the stored page contains.
                        echo doc_render_markdown((string)$page['content']);
                        ?>
                    </div>
                    
                    <!-- Last Updated Info -->
                    <?php if (!empty($page['last_updated'])): ?>
                        <div class="text-muted mt-4 pt-3 border-top">
                            <small>
                                <i class="fas fa-clock me-1"></i> 
                                Last updated: <?= date('F j, Y g:i A', strtotime($page['last_updated'])) ?>
                                <?php if (!empty($page['updated_by'])): ?>
                                    by <?= htmlspecialchars($page['updated_by']) ?>
                                <?php endif; ?>
                            </small>
                        </div>
                    <?php endif; ?>
                </div>
            </div>
        </div>
    </div>
</div>


<?php include __DIR__ . '/inc/footer.php'; ?>
