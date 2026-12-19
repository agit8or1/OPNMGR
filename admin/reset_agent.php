<?php
/**
 * Manual Agent Reset Interface
 *
 * Web interface for manually triggering agent resets for stale firewalls
 */

// Session, authentication and CSRF come from the standard bootstrap; this
// page used to start its own session and check only that someone was logged
// in, so any account - read-only included - could POST a reset and run the
// reset CLI, with no CSRF token either.
require_once __DIR__ . '/../inc/bootstrap.php';
require_once __DIR__ . '/../inc/db.php';
require_once __DIR__ . '/../inc/logging.php';
require_once __DIR__ . '/../inc/agent_auth.php';

requireLogin();
// Viewing the list needs the same role as acting on it.
requireAdmin();
// The strict script policy of inc/csp.php (a per-request nonce, no 'unsafe-inline'): this page does not use
// inc/header.php, which sends it for the application shell. The inline script in inc/head_assets.php carries the nonce.
require_once __DIR__ . '/../inc/csp.php';
csp_send_strict();

$success_message = '';
$error_message = '';
$reset_output = '';

// Handle reset request
$authz = ($_SERVER['REQUEST_METHOD'] === 'POST')
    ? agent_reset_request_authorized($_POST['csrf'] ?? '')
    : ['ok' => false, 'status' => 200, 'error' => ''];
if ($_SERVER['REQUEST_METHOD'] === 'POST' && !$authz['ok']) {
    http_response_code($authz['status']);
    $error_message = $authz['error'];
} elseif ($_SERVER['REQUEST_METHOD'] === 'POST' && isset($_POST['firewall_id'])) {
    $firewall_id = (int)$_POST['firewall_id'];
    $user_id = $_SESSION['user_id'] ?? null;

    // Get firewall info
    $stmt = db()->prepare("SELECT hostname, wan_ip FROM firewalls WHERE id = ?");
    $stmt->execute([$firewall_id]);
    $firewall = $stmt->fetch();

    if ($firewall) {
        // Log the manual reset attempt
        log_info('admin', "Manual agent reset triggered for firewall $firewall_id by user $user_id", $user_id, $firewall_id);

        // Run the auto-reset script for this specific firewall
        // The CLI binary, not PHP_BINARY: under php-fpm that is the FPM daemon.
        $php_cli = is_executable('/usr/bin/php') ? '/usr/bin/php' : PHP_BINARY;
        $command = escapeshellarg($php_cli) . ' ' . escapeshellarg(dirname(__DIR__) . '/scripts/auto_reset_stale_agents.php')
                 . ' --force-firewall-id=' . (int)$firewall_id . ' --verbose 2>&1';
        $output = [];
        exec($command, $output, $return_code);

        $reset_output = implode("\n", $output);

        if ($return_code === 0) {
            $success_message = "Agent reset initiated for {$firewall['hostname']}. Check the output below for details.";
        } else {
            $error_message = "Agent reset completed with warnings. Check the output below.";
        }
    } else {
        $error_message = "Firewall not found.";
    }
}

// Get list of all firewalls with their status
$sql = "SELECT id, hostname, wan_ip, status, last_checkin, agent_version,
               TIMESTAMPDIFF(HOUR, last_checkin, NOW()) as hours_since_checkin
        FROM firewalls
        ORDER BY
            CASE
                WHEN last_checkin < DATE_SUB(NOW(), INTERVAL 24 HOUR) THEN 1
                WHEN last_checkin < DATE_SUB(NOW(), INTERVAL 2 HOUR) THEN 2
                ELSE 3
            END,
            last_checkin ASC";
$stmt = db()->query($sql);
$firewalls = $stmt->fetchAll();

?>
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Manual Agent Reset - OPNManager</title>
    <?php require __DIR__ . '/../inc/head_assets.php'; ?>
    <link rel="stylesheet" href="/assets/css/pages/reset_agent.css?v=<?= rawurlencode(APP_VERSION) ?>">
</head>
<body>
    <?php /* inc/nav.php has never existed; this page renders its own shell. */ ?>

    <div class="container mt-4">
        <h2><i class="fas fa-sync-alt"></i> Manual Agent Reset</h2>
        <p class="text-muted">Manually trigger agent resets for firewalls that haven't checked in recently.</p>

        <?php if ($success_message): ?>
            <div class="alert alert-success alert-dismissible fade show">
                <i class="fas fa-check-circle"></i> <?= htmlspecialchars($success_message) ?>
                <button type="button" class="btn-close" data-bs-dismiss="alert" aria-label="Close"></button>
            </div>
        <?php endif; ?>

        <?php if ($error_message): ?>
            <div class="alert alert-warning alert-dismissible fade show">
                <i class="fas fa-exclamation-triangle"></i> <?= htmlspecialchars($error_message) ?>
                <button type="button" class="btn-close" data-bs-dismiss="alert" aria-label="Close"></button>
            </div>
        <?php endif; ?>

        <?php if ($reset_output): ?>
            <div class="card mb-4">
                <div class="card-header">
                    <strong>Reset Output</strong>
                </div>
                <div class="card-body">
                    <pre class="mb-0 scroll-y-400"><?= htmlspecialchars($reset_output) ?></pre>
                </div>
            </div>
        <?php endif; ?>

        <div class="card">
            <div class="card-header">
                <strong>Firewall Status</strong>
            </div>
            <div class="card-body">
                <div class="table-responsive">
                    <table class="table table-hover">
                        <thead>
                            <tr>
                                <th scope="col">ID</th>
                                <th scope="col">Hostname</th>
                                <th scope="col">WAN IP</th>
                                <th scope="col">Status</th>
                                <th scope="col">Last Check-In</th>
                                <th scope="col">Hours Stale</th>
                                <th scope="col">Agent Version</th>
                                <th scope="col">Action</th>
                            </tr>
                        </thead>
                        <tbody>
                            <?php foreach ($firewalls as $fw): ?>
                                <?php
                                    $row_class = '';
                                    if ($fw['hours_since_checkin'] >= 24) {
                                        $row_class = 'stale-critical';
                                    } elseif ($fw['hours_since_checkin'] >= 2) {
                                        $row_class = 'stale-warning';
                                    }

                                    $status_class = $fw['status'] === 'online' ? 'status-online' : 'status-offline';
                                ?>
                                <tr class="<?= $row_class ?>">
                                    <td><?= htmlspecialchars($fw['id']) ?></td>
                                    <td><?= htmlspecialchars($fw['hostname']) ?></td>
                                    <td><?= htmlspecialchars($fw['wan_ip'] ?: 'N/A') ?></td>
                                    <td class="<?= $status_class ?>">
                                        <i class="fas fa-circle"></i> <?= htmlspecialchars($fw['status']) ?>
                                    </td>
                                    <td><?= htmlspecialchars($fw['last_checkin']) ?></td>
                                    <td>
                                        <?php if ($fw['hours_since_checkin'] >= 24): ?>
                                            <span class="status-badge tone-danger"><?= $fw['hours_since_checkin'] ?>h</span>
                                        <?php elseif ($fw['hours_since_checkin'] >= 2): ?>
                                            <span class="status-badge tone-warning"><?= $fw['hours_since_checkin'] ?>h</span>
                                        <?php else: ?>
                                            <span class="status-badge tone-success"><?= $fw['hours_since_checkin'] ?>h</span>
                                        <?php endif; ?>
                                    </td>
                                    <td><?= htmlspecialchars($fw['agent_version'] ?: 'Unknown') ?></td>
                                    <td>
                                        <form method="POST" class="d-inline" data-confirm="<?= htmlspecialchars('Reset agent for ' . $fw['hostname'] . '?', ENT_QUOTES) ?>" data-confirm-danger>
                                            <input type="hidden" name="firewall_id" value="<?= (int)$fw['id'] ?>">
                                            <input type="hidden" name="csrf" value="<?= htmlspecialchars(csrf_token()) ?>">
                                            <button type="submit" class="btn btn-sm btn-warning">
                                                <i class="fas fa-redo"></i> Reset
                                            </button>
                                        </form>
                                    </td>
                                </tr>
                            <?php endforeach; ?>
                        </tbody>
                    </table>
                </div>
            </div>
        </div>

        <div class="card mt-4">
            <div class="card-header">
                <strong>About Auto-Reset</strong>
            </div>
            <div class="card-body">
                <p>The automatic agent reset system monitors all firewalls and performs the following actions:</p>
                <ul>
                    <li><strong>Every hour:</strong> Checks for agents that haven't checked in for 2+ hours</li>
                    <li><strong>Marks offline:</strong> Firewalls with no check-in for 24+ hours are marked offline</li>
                    <li><strong>Queues reset:</strong> Emergency reset commands are queued for stale agents</li>
                    <li><strong>SSH reset:</strong> Attempts to SSH into the firewall and restart the agent</li>
                </ul>
                <p class="mb-0">
                    <strong>Manual Reset:</strong> Use the "Reset" button above to immediately trigger an agent reset for a specific firewall.
                    This will attempt SSH-based reset and queue an emergency command.
                </p>
            </div>
        </div>
    </div>

    <script src="/assets/vendor/bootstrap-5.3.8/js/bootstrap.bundle.min.js"></script>
    <script src="/assets/js/confirm.js?v=<?= rawurlencode(APP_VERSION) ?>"></script>
</body>
</html>
