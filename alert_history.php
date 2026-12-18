<?php
require_once __DIR__ . '/inc/bootstrap.php';
requireLogin();
requireAdmin();

// Pagination
$page = isset($_GET['page']) ? max(1, (int)$_GET['page']) : 1;
$per_page = 50;
$offset = ($page - 1) * $per_page;

// Filters
// Only known values survive: both were echoed into the pagination links unescaped (Semgrep echoed-request, 3.128.0).
$level_filter = in_array($_GET['level'] ?? '', ['info', 'warning', 'critical'], true) ? (string)$_GET['level'] : '';
$firewall_filter = ctype_digit((string)($_GET['firewall'] ?? '')) ? (string)(int)$_GET['firewall'] : '';
$page_link = function (int $p) use ($level_filter, $firewall_filter): string {
    return htmlspecialchars('?' . http_build_query(array_filter(['page' => $p, 'level' => $level_filter, 'firewall' => $firewall_filter], fn($v) => $v !== '' && $v !== '0')), ENT_QUOTES, 'UTF-8');
};

// Build query
$where_clauses = [];
$params = [];

if ($level_filter && in_array($level_filter, ['info', 'warning', 'critical'])) {
    $where_clauses[] = "alert_level = ?";
    $params[] = $level_filter;
}

if ($firewall_filter && is_numeric($firewall_filter)) {
    $where_clauses[] = "firewall_id = ?";
    $params[] = (int)$firewall_filter;
}

$where_sql = $where_clauses ? 'WHERE ' . implode(' AND ', $where_clauses) : '';

// Get total count
$count_sql = "SELECT COUNT(*) FROM alert_history $where_sql";
$count_stmt = db()->prepare($count_sql);
$count_stmt->execute($params);
$total_alerts = $count_stmt->fetchColumn();
$total_pages = ceil($total_alerts / $per_page);

// Get alerts with firewall names
$sql = "
    SELECT 
        ah.*,
        f.hostname as firewall_hostname
    FROM alert_history ah
    LEFT JOIN firewalls f ON ah.firewall_id = f.id
    $where_sql
    ORDER BY ah.sent_at DESC
    LIMIT $per_page OFFSET $offset
";

$stmt = db()->prepare($sql);
$stmt->execute($params);
$alerts = $stmt->fetchAll(PDO::FETCH_ASSOC);

// Get firewalls for filter dropdown
$firewalls = db()->query("SELECT id, hostname FROM firewalls ORDER BY hostname")->fetchAll(PDO::FETCH_ASSOC);

include __DIR__ . '/inc/header.php';
?>

<div class="container-fluid">
    <div class="page-header"><h1>Notification log</h1>
        <div class="page-actions">
            <a href="/incidents.php" class="btn btn-outline-secondary"><i class="fas fa-exclamation-triangle me-2"></i>Incidents</a>
            <a href="/alerts.php" class="btn btn-outline-primary">
                <i class="fas fa-cog me-2"></i>Alert Settings
            </a>
        </div>
        <p class="page-description">Every email and Pushover notification sent for an incident, and whether it was delivered.
        Incidents themselves - what is wrong now - are on the <a href="/incidents.php">Incidents</a> page.</p>
    </div>

    <!-- Filters -->
    <div class="card mb-4">
        <div class="card-body">
            <form method="GET" class="row g-3">
                <div class="col-md-4">
                    <label class="form-label">Alert Level</label>
                    <select aria-label="Alert Level" name="level" class="form-select">
                        <option value="">All Levels</option>
                        <option value="info" <?php echo $level_filter === 'info' ? 'selected' : ''; ?>>Info</option>
                        <option value="warning" <?php echo $level_filter === 'warning' ? 'selected' : ''; ?>>Warning</option>
                        <option value="critical" <?php echo $level_filter === 'critical' ? 'selected' : ''; ?>>Critical</option>
                    </select>
                </div>
                <div class="col-md-4">
                    <label class="form-label">Firewall</label>
                    <select aria-label="Firewall" name="firewall" class="form-select">
                        <option value="">All Firewalls</option>
                        <?php foreach ($firewalls as $fw): ?>
                            <option value="<?php echo $fw['id']; ?>" <?php echo $firewall_filter == $fw['id'] ? 'selected' : ''; ?>>
                                <?php echo htmlspecialchars($fw['hostname']); ?>
                            </option>
                        <?php endforeach; ?>
                    </select>
                </div>
                <div class="col-md-4 d-flex align-items-end">
                    <button type="submit" class="btn btn-primary me-2">
                        <i class="fas fa-filter me-1"></i>Filter
                    </button>
                    <a href="/alert_history.php" class="btn btn-outline-secondary">
                        <i class="fas fa-times me-1"></i>Clear
                    </a>
                </div>
            </form>
        </div>
    </div>

    <!-- Stats -->
    <div class="row mb-4">
        <div class="col-md-12">
            <div class="card">
                <div class="card-body">
                    <div class="d-flex justify-content-around text-center">
                        <div>
                            <h2 class="h4 mb-0"><?php echo number_format($total_alerts); ?></h2>
                            <small class="text-muted">Total Alerts</small>
                        </div>
                        <div class="vr"></div>
                        <?php
                        $level_counts = db()->query("
                            SELECT alert_level, COUNT(*) as count 
                            FROM alert_history 
                            GROUP BY alert_level
                        ")->fetchAll(PDO::FETCH_KEY_PAIR);
                        ?>
                        <div>
                            <h2 class="h4 text-info mb-0"><?php echo number_format($level_counts['info'] ?? 0); ?></h2>
                            <small class="text-muted">Info</small>
                        </div>
                        <div class="vr"></div>
                        <div>
                            <h2 class="h4 text-warning mb-0"><?php echo number_format($level_counts['warning'] ?? 0); ?></h2>
                            <small class="text-muted">Warnings</small>
                        </div>
                        <div class="vr"></div>
                        <div>
                            <h2 class="h4 text-danger mb-0"><?php echo number_format($level_counts['critical'] ?? 0); ?></h2>
                            <small class="text-muted">Critical</small>
                        </div>
                    </div>
                </div>
            </div>
        </div>
    </div>

    <!-- Alert History Table -->
    <div class="card">
        <div class="card-body">
            <?php if (empty($alerts)): ?>
                <div class="alert alert-info text-center">
                    <i class="fas fa-info-circle me-2"></i>
                    No alerts found matching your criteria.
                </div>
            <?php else: ?>
                <div class="table-responsive">
                    <table class="table table-hover">
                        <thead>
                            <tr>
                                <th scope="col">Time</th>
                                <th scope="col">Level</th>
                                <th scope="col">Firewall</th>
                                <th scope="col">Message</th>
                                <th scope="col">Recipients</th>
                                <th scope="col">Status</th>
                            </tr>
                        </thead>
                        <tbody>
                            <?php foreach ($alerts as $alert): 
                                $level_class = [
                                    'info' => 'text-info',
                                    'warning' => 'text-warning',
                                    'critical' => 'text-danger'
                                ][$alert['alert_level']] ?? 'text-secondary';
                                
                                $level_icon = [
                                    'info' => 'info-circle',
                                    'warning' => 'exclamation-triangle',
                                    'critical' => 'exclamation-circle'
                                ][$alert['alert_level']] ?? 'circle';
                            ?>
                                <tr>
                                    <td>
                                        <?php echo date('M j, Y g:i A', strtotime($alert['sent_at'])); ?>
                                        <br>
                                        <small class="text-muted"><?php echo date('D', strtotime($alert['sent_at'])); ?></small>
                                    </td>
                                    <td>
                                        <span class="status-badge tone-neutral border <?php echo str_replace('text-', 'border-', $level_class); ?> <?php echo $level_class; ?>">
                                            <i class="fas fa-<?php echo $level_icon; ?> me-1"></i>
                                            <?php echo ucfirst($alert['alert_level']); ?>
                                        </span>
                                    </td>
                                    <td>
                                        <?php if ($alert['firewall_id']): ?>
                                            <a href="/firewall_details.php?id=<?php echo $alert['firewall_id']; ?>" class="text-decoration-none text-info">
                                                <?php echo htmlspecialchars($alert['firewall_hostname'] ?? 'Unknown'); ?>
                                            </a>
                                        <?php else: ?>
                                            <span class="text-muted">System</span>
                                        <?php endif; ?>
                                    </td>
                                    <td>
                                        <?php echo nl2br(htmlspecialchars($alert['message'])); ?>
                                    </td>
                                    <td>
                                        <small class="text-muted">
                                            <?php
                                            // `recipients_count` and `status` are the columns
                                            // alert_history actually has. This block used to read
                                            // `recipient_emails` and `sent_successfully`, neither of
                                            // which exists, so every row rendered as "Failed" with
                                            // "0 recipient(s)" regardless of what happened.
                                            $count = (int)($alert['recipients_count'] ?? 0);
                                            echo $count . ' recipient' . ($count === 1 ? '' : 's');
                                            ?>
                                            <?php if (!empty($alert['notification_method']) && $alert['notification_method'] !== 'email'): ?>
                                                <span class="text-secondary">&middot; <?php echo htmlspecialchars($alert['notification_method']); ?></span>
                                            <?php endif; ?>
                                        </small>
                                    </td>
                                    <td>
                                        <?php
                                        $status = $alert['status'] ?? 'sent';
                                        $badge  = ['sent' => 'bg-success', 'partial' => 'bg-warning text-dark', 'failed' => 'bg-danger'][$status] ?? 'bg-secondary';
                                        $icon   = ['sent' => 'fa-check', 'partial' => 'fa-triangle-exclamation', 'failed' => 'fa-times'][$status] ?? 'fa-question';
                                        ?>
                                        <span class="badge <?php echo $badge; ?>"
                                              <?php if (!empty($alert['error_message'])): ?>title="<?php echo htmlspecialchars($alert['error_message']); ?>"<?php endif; ?>>
                                            <i class="fas <?php echo $icon; ?> me-1"></i><?php echo htmlspecialchars(ucfirst($status)); ?>
                                        </span>
                                    </td>
                                </tr>
                            <?php endforeach; ?>
                        </tbody>
                    </table>
                </div>

                <!-- Pagination -->
                <?php if ($total_pages > 1): ?>
                    <nav aria-label="Alert history pagination">
                        <ul class="pagination justify-content-center mt-4">
                            <?php if ($page > 1): ?>
                                <li class="page-item">
                                    <a class="page-link" href="<?php echo $page_link($page - 1); ?>">
                                        Previous
                                    </a>
                                </li>
                            <?php endif; ?>
                            
                            <?php for ($i = max(1, $page - 2); $i <= min($total_pages, $page + 2); $i++): ?>
                                <li class="page-item <?php echo $i === $page ? 'active' : ''; ?>">
                                    <a class="page-link" href="<?php echo $page_link($i); ?>">
                                        <?php echo $i; ?>
                                    </a>
                                </li>
                            <?php endfor; ?>
                            
                            <?php if ($page < $total_pages): ?>
                                <li class="page-item">
                                    <a class="page-link" href="<?php echo $page_link($page + 1); ?>">
                                        Next
                                    </a>
                                </li>
                            <?php endif; ?>
                        </ul>
                    </nav>
                <?php endif; ?>
            <?php endif; ?>
        </div>
    </div>
</div>

<?php include __DIR__ . '/inc/footer.php'; ?>
