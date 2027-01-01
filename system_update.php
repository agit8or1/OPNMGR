<?php
require_once __DIR__ . '/inc/bootstrap.php';
requireLogin();
requireAdmin();
require_once __DIR__ . '/inc/env.php';

$page_title = "System Update";

$message = '';
$message_type = '';
$update_available = false;
$current_version = file_exists(__DIR__ . '/VERSION') ? trim(file_get_contents(__DIR__ . '/VERSION')) : 'Unknown';
$latest_version = 'Checking...';
$commit_log = [];
$local_commit = 'unknown';

// GitHub configuration
$github_repo = env('GITHUB_REPO', 'OPNMGR'); // case-sensitive: github.com/agit8or1/OPNMGR
$github_username = env('GITHUB_USERNAME', 'agit8or1');
// REMOVED: GITHUB_PAT - No longer needed for public repo checks

require_once __DIR__ . '/inc/system_update.php';
require_once __DIR__ . '/inc/php_security/render.php';

// PHP security (3.141.0): the stored result of the daily check; the first visit runs one.
$phpsec = null;
try {
    $phpsec = phpsec_last_result() ?? phpsec_run([], true, 'first view');
} catch (Throwable $e) {
    error_log('system_update php security: ' . $e->getMessage());
}

/**
 * Read the real state of the git checkout via the privileged wrapper.
 *
 * www-data cannot read /home/administrator/opnsense directly, so this goes
 * through /usr/local/sbin/opnmgr-update-wrapper, which prints key=value lines
 * (parsed by sysupdate_parse_status() in inc/system_update.php).
 */
function opnmgr_git_status(): array {
    $output = [];
    $rc = 1;
    exec('sudo /usr/local/sbin/opnmgr-update-wrapper status 2>/dev/null', $output, $rc);
    return sysupdate_parse_status($output, $rc);
}

// Auto-check for updates on page load (not on POST requests)
$should_check_updates = ($_SERVER['REQUEST_METHOD'] !== 'POST');

// Check for updates (auto on page load, or manual via button)
if (isset($_POST['check_updates']) || $should_check_updates) {
    $github_api_url = "https://api.github.com/repos/{$github_username}/{$github_repo}/commits/main";

    $ch = curl_init();
    curl_setopt($ch, CURLOPT_URL, $github_api_url);
    curl_setopt($ch, CURLOPT_RETURNTRANSFER, true);
    curl_setopt($ch, CURLOPT_USERAGENT, 'OPNsense-Manager');

    // No authentication needed for public repos
    curl_setopt($ch, CURLOPT_HTTPHEADER, [
        "Accept: application/vnd.github.v3+json"
    ]);

    $response = curl_exec($ch);
    $http_code = curl_getinfo($ch, CURLINFO_HTTP_CODE);
    curl_close($ch);

    if ($http_code === 200) {
        $commit_data = json_decode($response, true);
        $latest_commit = substr($commit_data['sha'], 0, 7);

        // Ask git what the checkout actually is, rather than comparing the
        // COMMIT file against GitHub for inequality.
        //
        // The old logic said "update available" whenever the two hashes
        // differed, which is also true when the checkout is AHEAD of the
        // remote (working on a branch, or carrying unpushed commits). It also
        // trusted the COMMIT file, which is written by hand and drifts.
        $git = opnmgr_git_status();
        $local_commit = $git['head'] !== '' ? $git['head'] : 'unknown';

        // The message rules are in sysupdate_status_message() (inc/system_update.php).
        $status = sysupdate_status_message($git);
        $message = $status['message'];
        $message_type = $status['type'];
        $update_available = $status['update_available'];

        // Get recent commits
        $commits_api_url = "https://api.github.com/repos/{$github_username}/{$github_repo}/commits?per_page=10";
        $ch = curl_init();
        curl_setopt($ch, CURLOPT_URL, $commits_api_url);
        curl_setopt($ch, CURLOPT_RETURNTRANSFER, true);
        curl_setopt($ch, CURLOPT_USERAGENT, 'OPNsense-Manager');

        if (!empty($github_token)) {
            curl_setopt($ch, CURLOPT_HTTPHEADER, [
                "Authorization: token {$github_token}",
                "Accept: application/vnd.github.v3+json"
            ]);
        }

        $commits_response = curl_exec($ch);
        curl_close($ch);

        if (!empty($commits_response)) {
            $commit_log = json_decode($commits_response, true);
        }
    } else {
        $message = "Failed to check for updates. HTTP Code: {$http_code}";
        $message_type = 'danger';
    }
}

// Update is now handled via SSE stream (api/system_update_stream.php)
$update_log = [];

include __DIR__ . '/inc/header.php';
?>

<link rel="stylesheet" href="/assets/css/pages/system_update.css?v=<?= rawurlencode(APP_VERSION) ?>">

<div class="container-fluid">
    <div class="page-header">
        <h1>System update</h1>
        <p class="page-description">Update OPNsense Manager from the GitHub repository.</p>
    </div>

    <?php if ($message): ?>
        <div class="alert alert-<?php echo $message_type; ?> alert-dismissible fade show">
            <i class="fas fa-<?php echo $message_type === 'success' ? 'check-circle' : 'exclamation-triangle'; ?> me-2"></i>
            <?php echo htmlspecialchars($message); ?>
            <button type="button" class="btn-close" data-bs-dismiss="alert" aria-label="Close"></button>
        </div>
    <?php endif; ?>

    <!-- Current Version -->
    <div class="row mb-4">
        <div class="col-md-6">
            <div class="update-card">
                <h2 class="h5 mb-3"><i class="fas fa-code-branch me-2"></i>Current Version</h2>
                <div class="text-center">
                    <span class="version-badge bg-primary">
                        <?php echo htmlspecialchars($current_version); ?>
                    </span>
                </div>
                <div class="mt-3 text-center">
                    <form method="post" class="d-inline">
                        <button type="submit" name="check_updates" class="btn btn-primary">
                            <i class="fas fa-search me-2"></i>Check for Updates
                        </button>
                    </form>
                </div>
            </div>
        </div>

        <div class="col-md-6">
            <div class="update-card">
                <h2 class="h5 mb-3"><i class="fas fa-info-circle me-2"></i>Repository Info</h2>
                <dl class="row mb-0">
                    <dt class="col-sm-4">Repository:</dt>
                    <dd class="col-sm-8">
                        <a href="https://github.com/<?php echo htmlspecialchars($github_username . '/' . $github_repo); ?>" target="_blank">
                            <?php echo htmlspecialchars($github_username . '/' . $github_repo); ?>
                            <i class="fas fa-external-link-alt ms-1"></i>
                        </a>
                    </dd>

                    <dt class="col-sm-4">Branch:</dt>
                    <dd class="col-sm-8">
                        <span class="status-badge tone-info">main</span>
                    </dd>

                    <dt class="col-sm-4">Commit:</dt>
                    <dd class="col-sm-8">
                        <code><?php echo htmlspecialchars($local_commit); ?></code>
                    </dd>
                </dl>
            </div>
        </div>
    </div>

    <?= phpsec_render_section($phpsec, phpsec_setting('php_security_advisory_error') ?: null) ?>

    <?php if ($library_drift = sysupdate_library_drift(__DIR__)): ?>
        <div class="alert alert-warning" role="status">
            <strong>PHP libraries are out of date:</strong> <?= htmlspecialchars(implode(', ', $library_drift)) ?>.
            An update can include security fixes for them. Run <code>composer install --no-dev</code> in the git checkout, then
            <code>sudo /usr/local/sbin/opnmgr-update-wrapper sync</code>.
        </div>
    <?php endif; ?>

    <?php if ($update_available): ?>
        <div class="warning-box" id="update-prompt">
            <h2 class="h5 text-warning mb-2"><i class="fas fa-exclamation-triangle me-2"></i>Update Available</h2>
            <p class="mb-3">A new version is available. Before updating:</p>
            <ul class="mb-3">
                <li>A database backup will be created automatically</li>
                <li>Your local changes will be stashed</li>
                <li>The application will pull the latest code from GitHub</li>
                <li>You can rollback using the backup if needed</li>
            </ul>
            <button type="button" class="btn btn-warning" id="btn-update">
                <i class="fas fa-download me-2"></i>Update Now
            </button>
        </div>
    <?php endif; ?>

    <!-- Real-time Update Progress -->
    <div class="row mb-4" id="update-progress" style="display: none;">
        <div class="col-12">
            <div class="update-card">
                <h2 class="h5 mb-3"><i class="fas fa-terminal me-2"></i>Update Progress</h2>
                <div id="progress-steps">
                    <div class="progress-step" id="step-backup_dir">
                        <i class="fas fa-circle text-muted me-2 step-icon"></i>
                        <span class="step-label">Create backup directory</span>
                        <span class="step-status ms-2"></span>
                    </div>
                    <div class="progress-step" id="step-db_backup">
                        <i class="fas fa-circle text-muted me-2 step-icon"></i>
                        <span class="step-label">Backup database</span>
                        <span class="step-status ms-2"></span>
                    </div>
                    <div class="progress-step" id="step-git_stash">
                        <i class="fas fa-circle text-muted me-2 step-icon"></i>
                        <span class="step-label">Stash local changes</span>
                        <span class="step-status ms-2"></span>
                    </div>
                    <div class="progress-step" id="step-git_pull">
                        <i class="fas fa-circle text-muted me-2 step-icon"></i>
                        <span class="step-label">Pull latest code from GitHub</span>
                        <span class="step-status ms-2"></span>
                    </div>
                    <div class="progress-step" id="step-php_preflight">
                        <i class="fas fa-circle text-muted me-2 step-icon"></i>
                        <span class="step-label">Check PHP against the new release</span>
                        <span class="step-status ms-2"></span>
                    </div>
                    <div class="progress-step" id="step-sync">
                        <i class="fas fa-circle text-muted me-2 step-icon"></i>
                        <span class="step-label">Sync to production</span>
                        <span class="step-status ms-2"></span>
                    </div>
                    <div class="progress-step" id="step-migrate">
                        <i class="fas fa-circle text-muted me-2 step-icon"></i>
                        <span class="step-label">Apply database migrations</span>
                        <span class="step-status ms-2"></span>
                    </div>
                    <div class="progress-step" id="step-post_update">
                        <i class="fas fa-circle text-muted me-2 step-icon"></i>
                        <span class="step-label">Run post-update scripts</span>
                        <span class="step-status ms-2"></span>
                    </div>
                    <div class="progress-step" id="step-php_verify">
                        <i class="fas fa-circle text-muted me-2 step-icon"></i>
                        <span class="step-label">Verify PHP security</span>
                        <span class="step-status ms-2"></span>
                    </div>
                    <div class="progress-step" id="step-version">
                        <i class="fas fa-circle text-muted me-2 step-icon"></i>
                        <span class="step-label">Update version info</span>
                        <span class="step-status ms-2"></span>
                    </div>
                </div>
                <div class="mt-3" id="progress-bar-container">
                    <div class="progress progress-sm">
                        <div class="progress-bar bg-primary update-progress-bar" id="update-progress-bar" role="progressbar" style="width: 0%;"></div>
                    </div>
                    <small id="progress-text" class="text-muted mt-1 d-block" role="status">Starting update...</small>
                </div>
                <div class="mt-3" id="update-result" role="status" style="display: none;"></div>
            </div>
        </div>
    </div>

    <?php if (!empty($commit_log)): ?>
        <div class="row mb-4">
            <div class="col-12">
                <div class="update-card">
                    <h2 class="h5 mb-3"><i class="fas fa-list me-2"></i>Recent Changes</h2>
                    <?php foreach (array_slice($commit_log, 0, 10) as $commit): ?>
                        <div class="commit-item">
                            <div class="d-flex justify-content-between align-items-start mb-2">
                                <div>
                                    <span class="commit-sha"><?php echo substr($commit['sha'], 0, 7); ?></span>
                                    <span class="ms-2 text-muted">by <?php echo htmlspecialchars($commit['commit']['author']['name']); ?></span>
                                </div>
                                <small class="text-muted">
                                    <?php
                                    $date = new DateTime($commit['commit']['author']['date']);
                                    echo $date->format('M d, Y H:i');
                                    ?>
                                </small>
                            </div>
                            <div>
                                <?php
                                // This printed $message_lines[0] and discarded the rest,
                                // so every commit showed as a one-line summary while the
                                // body - which is where the reasoning actually lives -
                                // was thrown away. The subject stays prominent; the body
                                // is there for anyone who wants it.
                                $message = (string) ($commit['commit']['message'] ?? '');
                                $split   = preg_split("/\r?\n/", $message, 2);
                                $subject = trim($split[0] ?? '');
                                $body    = trim($split[1] ?? '');

                                // Attribution trailers are not part of the explanation.
                                $body = trim(preg_replace(
                                    '/^(Co-Authored-By|Signed-off-by|Co-authored-by):.*$/mi', '', $body
                                ));
                                ?>
                                <div class="commit-subject"><?php echo htmlspecialchars($subject); ?></div>
                                <?php if ($body !== ''): ?>
                                <details class="commit-details mt-2">
                                    <summary>Details</summary>
                                    <pre class="commit-body"><?php echo htmlspecialchars($body); ?></pre>
                                </details>
                                <?php endif; ?>
                            </div>
                        </div>
                    <?php endforeach; ?>
                </div>
            </div>
        </div>
    <?php endif; ?>

    <!-- Help Section -->
    <div class="row">
        <div class="col-12">
            <div class="update-card">
                <h2 class="h5 mb-3"><i class="fas fa-question-circle me-2"></i>Manual Update</h2>
                <p>If the automatic update fails, you can update manually:</p>
                <div class="update-log">
cd <?php echo htmlspecialchars(__DIR__); ?>

# Backup database
mysqldump -u opnsense_user -p opnsense_fw > backup_$(date +%Y%m%d_%H%M%S).sql

# Pull updates
git stash
git pull origin main

# If using private repo with token:
git pull https://YOUR_TOKEN@github.com/<?php echo htmlspecialchars($github_username . '/' . $github_repo); ?>.git main

# Update the PHP libraries and the database
composer install --no-dev
php scripts/migrate.php
                </div>
            </div>
        </div>
    </div>
</div>

<script nonce="<?= csp_nonce() ?>">
const csrfToken = '<?php echo csrf_token(); ?>';
const totalSteps = 9;
let completedSteps = 0;

async function startUpdate() {
    // The click event, captured before the confirmation dialog (window.event is gone after an await).
    const event = window.event;
    if (!(await opnmgrConfirm('Are you sure you want to update? This will pull the latest code from GitHub.'))) return;

    document.getElementById('btn-update').disabled = true;
    document.getElementById('btn-update').innerHTML = '<i class="fas fa-spinner fa-spin me-2"></i>Updating...';
    document.getElementById('update-progress').style.display = '';
    document.getElementById('update-prompt').style.display = 'none';

    const evtSource = new EventSource('/api/system_update_stream.php?csrf_token=' + encodeURIComponent(csrfToken));

    evtSource.onmessage = function(event) {
        const data = JSON.parse(event.data);
        const step = data.step;
        const message = data.message;
        const status = data.status;

        if (step === 'done') {
            evtSource.close();
            document.getElementById('update-progress-bar').style.width = '100%';
            document.getElementById('update-progress-bar').className = 'progress-bar update-progress-bar '
                + (status === 'done' ? 'bg-success' : (status === 'warn' ? 'bg-warning' : 'bg-danger'));
            document.getElementById('progress-text').textContent = message;

            const result = document.getElementById('update-result');
            result.style.display = '';
            if (status === 'done' || status === 'warn') {
                result.innerHTML = '<div class="alert alert-' + (status === 'done' ? 'success' : 'warning') + ' mb-0"><i class="fas fa-check-circle me-2"></i>' + message + ' <a href="#" class="ms-2" id="update-reload"><strong>Reload page</strong></a></div>';
                // A listener, not a javascript: URL (the strict Content-Security-Policy blocks those).
                document.getElementById('update-reload').addEventListener('click', function(e) {
                    e.preventDefault();
                    location.reload();
                });
            } else {
                result.innerHTML = '<div class="alert alert-danger mb-0"><i class="fas fa-times-circle me-2"></i>' + message + '</div>';
            }
            return;
        }

        const el = document.getElementById('step-' + step);
        if (!el) return;

        const icon = el.querySelector('.step-icon');
        const statusSpan = el.querySelector('.step-status');

        if (status === 'running') {
            el.className = 'progress-step active';
            icon.className = 'fas fa-spinner fa-spin me-2 step-icon text-info';
            statusSpan.textContent = '';
            document.getElementById('progress-text').textContent = message;
        } else if (status === 'done') {
            el.className = 'progress-step completed';
            icon.className = 'fas fa-check-circle me-2 step-icon text-success';
            statusSpan.textContent = message;
            statusSpan.className = 'step-status ms-2 text-muted';
            completedSteps++;
            document.getElementById('update-progress-bar').style.width = Math.round((completedSteps / totalSteps) * 100) + '%';
        } else if (status === 'warn') {
            el.className = 'progress-step warned';
            icon.className = 'fas fa-exclamation-triangle me-2 step-icon text-warning';
            statusSpan.textContent = message;
            statusSpan.className = 'step-status ms-2 text-warning';
            completedSteps++;
            document.getElementById('update-progress-bar').style.width = Math.round((completedSteps / totalSteps) * 100) + '%';
        } else if (status === 'error') {
            el.className = 'progress-step failed';
            icon.className = 'fas fa-times-circle me-2 step-icon text-danger';
            statusSpan.textContent = message;
            statusSpan.className = 'step-status ms-2 text-danger';
        }
    };

    evtSource.onerror = function() {
        evtSource.close();
        document.getElementById('progress-text').textContent = 'Connection lost';
        document.getElementById('update-progress-bar').className = 'progress-bar bg-danger';
    };
}

// Wired here, not onclick=: the strict Content-Security-Policy runs no inline handlers.
document.getElementById('btn-update')?.addEventListener('click', function() { startUpdate(); });

// PHP security: Check now (3.141.0). Read-only on the server; the page reloads to show the stored result.
document.getElementById('phpsec-check')?.addEventListener('click', async function() {
    const btn = this;
    btn.disabled = true;
    btn.innerHTML = '<i class="fas fa-spinner fa-spin me-1" aria-hidden="true"></i>Checking...';
    try {
        const r = await fetch('/api/php_security_check.php', {method: 'POST', credentials: 'same-origin',
            headers: {'Content-Type': 'application/json', 'X-CSRF-Token': csrfToken}, body: JSON.stringify({csrf: csrfToken})});
        const data = await r.json();
        if (data.success) { location.hash = 'php-security'; location.reload(); return; }
        alert(data.message || 'The check failed');
    } catch (e) {
        alert('The check failed: ' + e.message);
    }
    btn.disabled = false;
    btn.innerHTML = '<i class="fas fa-rotate me-1" aria-hidden="true"></i>Check now';
});
</script>

<?php include __DIR__ . '/inc/footer.php'; ?>
