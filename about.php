<?php
require_once __DIR__ . '/inc/bootstrap.php';
requireLogin();

$versionInfo = getVersionInfo();
$systemHealth = getSystemHealth();

// Get system stats
$stmt = db()->query("SELECT COUNT(*) as total_firewalls FROM firewalls");
$firewall_count = $stmt->fetchColumn();

$stmt = db()->query("SELECT COUNT(*) as active_agents FROM firewalls WHERE status = 'online' AND last_checkin > DATE_SUB(NOW(), INTERVAL 5 MINUTE)");
$active_agents = $stmt->fetchColumn();

$stmt = db()->query("SELECT COUNT(*) as total_backups FROM backups");
$total_backups = $stmt->fetchColumn();

include __DIR__ . '/inc/header.php';
?>

<div class="page-header"><h1>About <?= APP_NAME ?></h1>
  <p class="page-description">Version, system health, statistics and the change history of this installation.</p></div>

<div class="container-fluid">
    <div class="row">
        <div class="col-12">
            <div class="card about-card">
                <div class="card-body">
                    <!-- Version Information -->
                    <div class="row mb-4">
                        <div class="col-md-6">
                            <h2 class="h4"><i class="fas fa-code-branch me-2"></i>Version Information</h2>
                            <table class="table table-sm">
                                <tr>
                                    <th scope="row" width="40%">Application</th>
                                    <td>
                                        <strong><?= $versionInfo['app']['version'] ?></strong>
                                        <span class="badge bg-success ms-2"><?= $versionInfo['app']['codename'] ?></span>
                                    </td>
                                </tr>
                                <tr>
                                    <th scope="row">Release Date</th>
                                    <td><?= $versionInfo['app']['date'] ?></td>
                                </tr>
                                <tr>
                                    <th scope="row">Agent Version</th>
                                    <td>
                                        <?= $versionInfo['agent']['version'] ?>
                                        <small class="text-muted">(Min: <?= $versionInfo['agent']['min_supported'] ?>)</small>
                                    </td>
                                </tr>
                                <tr>
                                    <th scope="row">Tunnel Proxy</th>
                                    <td><?= $versionInfo['tunnel_proxy']['version'] ?></td>
                                </tr>
                                <tr>
                                    <th scope="row">Database Schema</th>
                                    <td><?= $versionInfo['database']['version'] ?></td>
                                </tr>
                                <tr>
                                    <th scope="row">API Version</th>
                                    <td><?= $versionInfo['api']['version'] ?></td>
                                </tr>
                            </table>
                        </div>

                        <div class="col-md-6">
                            <h2 class="h4"><i class="fas fa-heartbeat me-2"></i>System Health</h2>
                            <table class="table table-sm">
                                <tr>
                                    <th scope="row" width="40%">Overall Status</th>
                                    <td>
                                        <?php if ($systemHealth['status'] == 'healthy'): ?>
                                            <span class="badge bg-success"><i class="fas fa-check me-1"></i>Healthy</span>
                                        <?php else: ?>
                                            <span class="badge bg-danger"><i class="fas fa-exclamation-triangle me-1"></i>Issues Detected</span>
                                        <?php endif; ?>
                                    </td>
                                </tr>
                                <?php foreach ($systemHealth['checks'] as $check_name => $check): ?>
                                <tr>
                                    <th scope="row"><?= ucwords(str_replace('_', ' ', $check_name)) ?></th>
                                    <td>
                                        <?php if ($check['status'] == 'ok'): ?>
                                            <i class="fas fa-check-circle text-success me-1"></i>
                                        <?php elseif ($check['status'] == 'warning'): ?>
                                            <i class="fas fa-exclamation-triangle text-warning me-1"></i>
                                        <?php else: ?>
                                            <i class="fas fa-times-circle text-danger me-1"></i>
                                        <?php endif; ?>
                                        <?= $check['message'] ?>
                                    </td>
                                </tr>
                                <?php endforeach; ?>
                            </table>
                        </div>
                    </div>

                    <!-- System Statistics -->
                    <div class="row mb-4">
                        <div class="col-md-12">
                            <h2 class="h4"><i class="fas fa-chart-bar me-2"></i>System Statistics</h2>
                            <div class="row">
                                <div class="col-md-3">
                                    <div class="card bg-primary mb-3">
                                        <div class="card-body text-center">
                                            <div class="kpi-value"><?= $firewall_count ?></div>
                                            <p class="mb-0">Total Firewalls</p>
                                        </div>
                                    </div>
                                </div>
                                <div class="col-md-3">
                                    <div class="card bg-success mb-3">
                                        <div class="card-body text-center">
                                            <div class="kpi-value"><?= $active_agents ?></div>
                                            <p class="mb-0">Active Agents</p>
                                        </div>
                                    </div>
                                </div>
                                <div class="col-md-3">
                                    <div class="card bg-info mb-3">
                                        <div class="card-body text-center">
                                            <div class="kpi-value"><?= $total_backups ?></div>
                                            <p class="mb-0">Total Backups</p>
                                        </div>
                                    </div>
                                </div>
                                <div class="col-md-3">
                                    <div class="card mb-3">
                                        <div class="card-body text-center">
                                            <div class="kpi-value"><?= substr(PHP_VERSION, 0, 3) ?></div>
                                            <p class="mb-0">PHP Version</p>
                                        </div>
                                    </div>
                                </div>
                            </div>
                        </div>
                    </div>

                    <!-- Key Features -->
                    <div class="row mb-4">
                        <div class="col-md-12">
                            <h2 class="h4"><i class="fas fa-star me-2"></i>Key Features</h2>
                            <div class="row">
                                <div class="col-md-6 mb-3">
                                    <div class="card h-100">
                                        <div class="card-body">
                                            <h3 class="h5 card-title">
                                                <i class="fas fa-brain text-primary me-2"></i>AI-Powered Configuration Analysis
                                            </h3>
                                            <p class="card-text">
                                                Intelligent AI-driven analysis of firewall configurations with automated security recommendations,
                                                risk assessment, and actionable insights for improving your security posture.
                                            </p>
                                        </div>
                                    </div>
                                </div>
                                <div class="col-md-6 mb-3">
                                    <div class="card h-100">
                                        <div class="card-body">
                                            <h3 class="h5 card-title">
                                                <i class="fas fa-lock text-danger me-2"></i>One-Click Emergency Lockdown
                                            </h3>
                                            <p class="card-text">
                                                Instantly secure your network with emergency lockdown mode. Blocks all non-essential traffic
                                                with a single click, perfect for responding to security incidents or threats.
                                            </p>
                                        </div>
                                    </div>
                                </div>
                                <div class="col-md-6 mb-3">
                                    <div class="card h-100">
                                        <div class="card-body">
                                            <h3 class="h5 card-title">
                                                <i class="fas fa-shield-alt text-success me-2"></i>Security Scanner (Snyk Integration)
                                            </h3>
                                            <p class="card-text">
                                                Continuous vulnerability scanning powered by Snyk. Track and remediate security issues
                                                with detailed reports showing critical, high, medium, and low severity vulnerabilities.
                                            </p>
                                        </div>
                                    </div>
                                </div>
                                <div class="col-md-6 mb-3">
                                    <div class="card h-100">
                                        <div class="card-body">
                                            <h3 class="h5 card-title">
                                                <i class="fas fa-network-wired text-info me-2"></i>Centralized Firewall Management
                                            </h3>
                                            <p class="card-text">
                                                Monitor and manage all your OPNsense firewalls from a single interface. Real-time status,
                                                remote command execution, automated backups, and secure on-demand tunneling.
                                            </p>
                                        </div>
                                    </div>
                                </div>
                            </div>
                        </div>
                    </div>

                    <!-- Recent Changes -->
                    <div class="row">
                        <div class="col-md-12">
                            <h2 class="h4"><i class="fas fa-history me-2"></i>Recent Changes</h2>
                            <?php foreach (getChangelogEntries(3) as $entry): ?>
                            <div class="card changelog-card mb-2">
                                <div class="card-header">
                                    <strong>v<?= $entry['version'] ?></strong> - <?= $entry['title'] ?>
                                    <span class="badge bg-<?= $entry['type'] == 'major' ? 'danger' : 'info' ?> float-end">
                                        <?= ucfirst($entry['type']) ?> Release
                                    </span>
                                    <small class="text-muted ms-2"><?= $entry['date'] ?></small>
                                </div>
                                <div class="card-body">
                                    <ul class="mb-0">
                                        <?php foreach ($entry['changes'] as $change): ?>
                                        <li><?= $change ?></li>
                                        <?php endforeach; ?>
                                    </ul>
                                </div>
                            </div>
                            <?php endforeach; ?>
                        </div>
                    </div>
                </div>
            </div>
        </div>
    </div>
</div>

<?php include __DIR__ . '/inc/footer.php'; ?>
