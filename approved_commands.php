<?php
/**
 * Approved command catalogue (administrators).
 *
 * The allowlist for raw shell commands when Settings > Security policy is set to
 * "Approved commands only". api/queue_command.php enforces it through
 * inc/approved_commands.php; the matching rules are described there and on this
 * page. Before 3.83.0 nothing consulted this table.
 */
require_once __DIR__ . '/inc/bootstrap.php';
require_once __DIR__ . '/inc/agent_commands.php';
require_once __DIR__ . '/inc/approved_commands.php';
requireLogin();
requireAdmin();

$testCommand = '';
$testResult = null;

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    if (!csrf_verify($_POST['csrf'] ?? '')) {
        $error = 'CSRF verification failed.';
    } elseif (isset($_POST['add_command'])) {
        $pattern = trim($_POST['command_pattern'] ?? '');
        $description = trim($_POST['description'] ?? '');
        $category = (string)($_POST['category'] ?? 'system');
        $risk_level = (string)($_POST['risk_level'] ?? 'LOW');
        $requires_confirmation = isset($_POST['requires_confirmation']) ? 1 : 0;
        $timeout = (int)($_POST['timeout_seconds'] ?? 30);

        $problem = approved_command_pattern_problem($pattern);
        if ($problem !== null) {
            $error = $problem;
        } elseif ($description === '' || strlen($description) > 255) {
            $error = 'A description of up to 255 characters is required.';
        } elseif (!in_array($category, APPROVED_COMMAND_CATEGORIES, true) || !in_array($risk_level, APPROVED_COMMAND_RISKS, true)) {
            $error = 'Unknown category or risk level.';
        } elseif ($timeout < 1 || $timeout > APPROVED_COMMAND_AGENT_TIMEOUT) {
            $error = 'The timeout must be between 1 and ' . APPROVED_COMMAND_AGENT_TIMEOUT . ' seconds (the agent stops every command at ' . APPROVED_COMMAND_AGENT_TIMEOUT . ').';
        } else {
            try {
                $stmt = db()->prepare('INSERT INTO approved_commands (command_pattern, description, category, risk_level, requires_confirmation, timeout_seconds) VALUES (?, ?, ?, ?, ?, ?)');
                $stmt->execute([$pattern, $description, $category, $risk_level, $requires_confirmation, $timeout]);
                audit_log('command.catalogue', [
                    'object_type' => 'approved_command',
                    'object_id'   => (string)db()->lastInsertId(),
                    'message'     => 'Approved command added: ' . substr($pattern, 0, 200),
                    'metadata'    => ['pattern' => $pattern, 'risk' => $risk_level, 'requires_confirmation' => (bool)$requires_confirmation, 'timeout' => $timeout],
                ]);
                $success = 'Command added.';
            } catch (PDOException $e) {
                $error = $e->getCode() === '23000' ? 'That pattern is already in the catalogue.' : 'An internal error occurred while adding the command.';
                if ($e->getCode() !== '23000') error_log('approved_commands.php: ' . $e->getMessage());
            }
        }
    } elseif (isset($_POST['delete_command'])) {
        $id = (int)($_POST['command_id'] ?? 0);
        if ($id > 0) {
            try {
                $row = db()->prepare('SELECT command_pattern FROM approved_commands WHERE id = ?');
                $row->execute([$id]);
                $pattern = $row->fetchColumn();
                if ($pattern !== false) {
                    db()->prepare('DELETE FROM approved_commands WHERE id = ?')->execute([$id]);
                    audit_log('command.catalogue', [
                        'object_type' => 'approved_command',
                        'object_id'   => (string)$id,
                        'message'     => 'Approved command removed: ' . substr((string)$pattern, 0, 200),
                    ]);
                    $success = 'Command removed.';
                }
            } catch (Throwable $e) {
                error_log('approved_commands.php: ' . $e->getMessage());
                $error = 'An internal error occurred while removing the command.';
            }
        }
    } elseif (isset($_POST['test_command'])) {
        $testCommand = trim((string)($_POST['command'] ?? ''));
        if ($testCommand !== '') $testResult = approved_command_check($testCommand);
    }
}

$commands = db()->query('SELECT * FROM approved_commands ORDER BY category, risk_level, command_pattern')->fetchAll(PDO::FETCH_ASSOC);
$stats = db()->query('SELECT category, risk_level, COUNT(*) as count FROM approved_commands GROUP BY category, risk_level ORDER BY category, risk_level')->fetchAll(PDO::FETCH_ASSOC);
$rawMode = raw_command_mode();

include __DIR__ . '/inc/header.php';
?>

<div class="page-header"><h1>Approved Commands Management</h1>
    <div class="page-actions">
        <a href="/settings.php" class="btn btn-outline-light btn-sm">
            <i class="fas fa-arrow-left me-1"></i>Back to Settings
        </a>
    </div>
    <p class="page-description">The commands OPNManager may run on firewalls, and how each one is matched and confirmed.</p>
</div>

<div class="card">
    <div class="card-body">
        
        <?php if (isset($error)): ?>
            <div class="alert alert-danger"><?php echo htmlspecialchars($error); ?></div>
        <?php endif; ?>
        
        <?php if (isset($success)): ?>
            <div class="alert alert-success"><?php echo htmlspecialchars($success); ?></div>
        <?php endif; ?>
        
        <?php
        [$modeClass, $modeText] = match ($rawMode) {
            'approved' => ['success', 'Raw shell is limited to this catalogue: only commands that match an entry below are queued.'],
            'any'      => ['danger', 'Raw shell is unrestricted: any command runs, and this catalogue is not enforced.'],
            default    => ['secondary', 'Raw shell is off: no raw command runs, whatever this catalogue holds.'],
        };
        ?>
        <div class="alert alert-<?php echo $modeClass; ?> small">
            <?php echo htmlspecialchars($modeText); ?>
            Change it under <a href="/settings.php">Settings &gt; Security policy</a>.
        </div>

        <div class="card p-3 border border-secondary mb-4">
            <h2 class="h6 fw-bold mb-2">How commands are matched</h2>
            <ul class="small mb-2">
                <li>A command must match a pattern exactly, character for character, apart from the wildcards.</li>
                <li>Each <code>%</code> stands for one plain argument: letters, digits and <code>. _ : / @ = + , -</code> only.
                    No spaces, quotes or shell characters (<code>; | &amp; $ ` &lt; &gt; ( )</code>), it may not start with <code>-</code>,
                    and it may not contain <code>..</code>. Any shell syntax has to be written into the pattern itself.</li>
                <li>If several entries match, the strictest applies: the highest risk, confirmation if any entry asks for it, the shortest timeout.
                    Timeouts below <?php echo APPROVED_COMMAND_AGENT_TIMEOUT; ?> seconds are enforced on the firewall with <code>timeout</code>.</li>
            </ul>
            <form method="post" class="row g-2 align-items-center">
                <input type="hidden" name="csrf" value="<?php echo csrf_token(); ?>">
                <div class="col-md-8"><input type="text" name="command" class="form-control form-control-sm" placeholder="Test a command, e.g. ping -c 4 192.0.2.1" value="<?php echo htmlspecialchars($testCommand); ?>"></div>
                <div class="col-md-4"><button type="submit" name="test_command" class="btn btn-outline-info btn-sm"><i class="fas fa-vial me-1"></i>Test against the catalogue</button></div>
            </form>
            <?php if ($testResult !== null): ?>
                <div class="alert alert-<?php echo $testResult['approved'] ? 'success' : 'warning'; ?> small mt-2 mb-0" id="approved-command-test">
                    <?php if ($testResult['approved']): ?>
                        Approved: risk <?php echo htmlspecialchars($testResult['risk']); ?>,
                        <?php echo $testResult['requires_confirmation'] ? 'confirmation required' : 'no confirmation needed'; ?>,
                        timeout <?php echo (int)$testResult['timeout_seconds']; ?>s.
                        Matches <?php echo implode(', ', array_map(fn($m) => '<code>' . htmlspecialchars($m['command_pattern']) . '</code>', $testResult['matches'])); ?>.
                    <?php else: ?>
                        Not approved: no entry matches this command.
                    <?php endif; ?>
                </div>
            <?php endif; ?>
        </div>

        <!-- Statistics -->
        <div class="row mb-4">
            <div class="col-md-12">
                <div class="card p-3 border border-secondary">
                    <h2 class="h6 fw-bold mb-3">Command Statistics</h2>
                    <div class="row">
                        <?php
                        $category_counts = [];
                        $risk_counts = ['LOW' => 0, 'MEDIUM' => 0, 'HIGH' => 0, 'CRITICAL' => 0];
                        foreach ($stats as $stat) {
                            $category_counts[$stat['category']] = ($category_counts[$stat['category']] ?? 0) + $stat['count'];
                            $risk_counts[$stat['risk_level']] += $stat['count'];
                        }
                        ?>
                        <div class="col-md-6">
                            <strong>By Category:</strong><br>
                            <?php foreach ($category_counts as $cat => $count): ?>
                                <span class="badge bg-info me-2"><?php echo htmlspecialchars(ucfirst($cat)); ?>: <?php echo (int)$count; ?></span>
                            <?php endforeach; ?>
                        </div>
                        <div class="col-md-6">
                            <strong>By Risk Level:</strong><br>
                            <span class="badge bg-success me-1">LOW: <?php echo $risk_counts['LOW']; ?></span>
                            <span class="badge bg-warning me-1">MEDIUM: <?php echo $risk_counts['MEDIUM']; ?></span>
                            <span class="badge bg-danger me-1">HIGH: <?php echo $risk_counts['HIGH']; ?></span>
                            <span class="badge bg-dark">CRITICAL: <?php echo $risk_counts['CRITICAL']; ?></span>
                        </div>
                    </div>
                </div>
            </div>
        </div>
        
        <!-- Add New Command -->
        <div class="row mb-4">
            <div class="col-md-12">
                <div class="card p-3 border border-secondary">
                    <h2 class="h6 fw-bold mb-3">Add New Approved Command</h2>
                    <form method="post">
                        <input type="hidden" name="csrf" value="<?php echo csrf_token(); ?>">
                        <div class="row">
                            <div class="col-md-6">
                                <div class="mb-3">
                                    <label class="form-label">Command Pattern</label>
                                    <input aria-label="Command Pattern" type="text" name="command_pattern" class="form-control" placeholder="e.g., ping -c 4 %" required>
                                    <small class="text-muted">Use % for one plain argument (see the matching rules above)</small>
                                </div>
                                <div class="mb-3">
                                    <label class="form-label">Description</label>
                                    <input aria-label="Description" type="text" name="description" class="form-control" placeholder="e.g., Network connectivity test" required>
                                </div>
                            </div>
                            <div class="col-md-6">
                                <div class="mb-3">
                                    <label class="form-label">Category</label>
                                    <select aria-label="Category" name="category" class="form-control">
                                        <option value="system">System</option>
                                        <option value="network">Network</option>
                                        <option value="packages">Packages</option>
                                        <option value="services">Services</option>
                                        <option value="logs">Logs</option>
                                        <option value="security">Security</option>
                                        <option value="agent">Agent</option>
                                        <option value="files">Files</option>
                                        <option value="backup">Backup</option>
                                    </select>
                                </div>
                                <div class="mb-3">
                                    <label class="form-label">Risk Level</label>
                                    <select aria-label="Risk Level" name="risk_level" class="form-control">
                                        <option value="LOW">LOW</option>
                                        <option value="MEDIUM">MEDIUM</option>
                                        <option value="HIGH">HIGH</option>
                                        <option value="CRITICAL">CRITICAL</option>
                                    </select>
                                </div>
                                <div class="mb-3">
                                    <label class="form-label" for="ac-timeout">Timeout (seconds)</label>
                                    <input type="number" name="timeout_seconds" id="ac-timeout" class="form-control" value="30" min="1" max="<?php echo APPROVED_COMMAND_AGENT_TIMEOUT; ?>">
                                </div>
                                <div class="mb-3">
                                    <div class="form-check">
                                        <input type="checkbox" name="requires_confirmation" id="ac-confirm" class="form-check-input">
                                        <label class="form-check-label" for="ac-confirm">Requires Confirmation</label>
                                    </div>
                                </div>
                            </div>
                        </div>
                        <button type="submit" name="add_command" class="btn btn-success">
                            <i class="fas fa-plus me-1"></i>Add Command
                        </button>
                    </form>
                </div>
            </div>
        </div>
        
        <!-- Commands List -->
        <div class="row">
            <div class="col-md-12">
                <div class="card p-3 border border-secondary">
                    <h2 class="h6 fw-bold mb-3">Approved Commands (<?php echo count($commands); ?>)</h2>
                    <div class="table-responsive">
                        <table class="table table-hover table-sm">
                            <thead>
                                <tr>
                                    <th scope="col">Pattern</th>
                                    <th scope="col">Description</th>
                                    <th scope="col">Category</th>
                                    <th scope="col">Risk</th>
                                    <th scope="col">Timeout</th>
                                    <th scope="col">Confirm</th>
                                    <th scope="col" class="text-end">Actions</th>
                                </tr>
                            </thead>
                            <tbody>
                                <?php foreach ($commands as $cmd): ?>
                                <tr>
                                    <td><code><?php echo htmlspecialchars($cmd['command_pattern']); ?></code></td>
                                    <td class="small"><?php echo htmlspecialchars($cmd['description']); ?></td>
                                    <td><span class="badge bg-info"><?php echo htmlspecialchars($cmd['category']); ?></span></td>
                                    <td>
                                        <?php
                                        $risk_class = match($cmd['risk_level']) {
                                            'LOW' => 'success',
                                            'MEDIUM' => 'warning',
                                            'HIGH' => 'danger',
                                            'CRITICAL' => 'dark',
                                            default => 'secondary'
                                        };
                                        ?>
                                        <span class="badge bg-<?php echo $risk_class; ?>"><?php echo htmlspecialchars($cmd['risk_level']); ?></span>
                                    </td>
                                    <td><small class="text-muted"><?php echo (int)$cmd['timeout_seconds']; ?>s</small></td>
                                    <td><?php echo $cmd['requires_confirmation'] ? '<i class="fas fa-check text-warning"></i>' : '<i class="fas fa-times text-muted"></i>'; ?></td>
                                    <td class="text-end">
                                        <form method="post" class="d-inline" data-confirm="Delete this command?">
                                            <input type="hidden" name="csrf" value="<?php echo csrf_token(); ?>">
                                            <input type="hidden" name="command_id" value="<?php echo (int)$cmd['id']; ?>">
                                            <button type="submit" name="delete_command" class="btn btn-sm btn-outline-danger" aria-label="Delete command" title="Delete">
                                                <i class="fas fa-trash" aria-hidden="true"></i>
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
        </div>
    </div>
</div>

<?php include __DIR__ . '/inc/footer.php'; ?>