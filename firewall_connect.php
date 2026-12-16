<?php
require_once __DIR__ . '/inc/bootstrap.php';
requireLogin();

$firewall_id = (int)($_GET['id'] ?? 0);

if (!$firewall_id) {
    header('Location: /firewalls.php');
    exit;
}
require_firewall_scope($firewall_id);

// Get firewall details
$stmt = db()->prepare("SELECT * FROM firewalls WHERE id = ?");
$stmt->execute([$firewall_id]);
$firewall = $stmt->fetch();

if (!$firewall) {
    header('Location: /firewalls.php');
    exit;
}

include __DIR__ . '/inc/header.php';
?>

<div class="page-header"><h1>Connect to <?php echo htmlspecialchars($firewall['hostname']); ?></h1></div>

<div class="container-fluid">
    <div class="row">
        <div class="col-md-12">
            <div class="card border-primary">
                <div class="card-body">
                    
                    <!-- Progress Indicator (Hidden by default) -->
                    <div id="connectionProgress" class="row justify-content-center mb-4" style="display: none;">
                        <div class="col-md-10">
                            <div class="card border-info">
                                <div class="card-body">
                                    <h5 class="text-center text-info mb-4">
                                        <i class="fas fa-spinner fa-spin me-2"></i>
                                        <span id="progressTitle">Establishing Connection</span>
                                    </h5>
                                    <div class="progress mb-3" style="height: 30px;">
                                        <div id="progressBar" class="progress-bar progress-bar-striped progress-bar-animated bg-info" 
                                             role="progressbar" style="width: 0%;" aria-valuenow="0" aria-valuemin="0" aria-valuemax="100">
                                            <span id="progressText">0%</span>
                                        </div>
                                    </div>
                                    <div id="progressSteps" class="text-center">
                                        <div class="mb-2"><i class="fas fa-circle text-muted me-2"></i><span class="text-muted">Checking firewall status...</span></div>
                                        <div class="mb-2"><i class="fas fa-circle text-muted me-2"></i><span class="text-muted">Configuring secure proxy...</span></div>
                                        <div class="mb-2"><i class="fas fa-circle text-muted me-2"></i><span class="text-muted">Testing connection...</span></div>
                                        <div class="mb-2"><i class="fas fa-circle text-muted me-2"></i><span class="text-muted">Opening firewall interface...</span></div>
                                    </div>
                                    <div id="progressError" class="alert alert-danger mt-3" role="alert" style="display: none;">
                                        <i class="fas fa-exclamation-triangle me-2" aria-hidden="true"></i>
                                        <span id="errorMessage"></span>
                                    </div>
                                </div>
                            </div>
                        </div>
                    </div>
                    
                    <!-- Secure Proxy Connection -->
                    <div id="connectionOptions" class="row justify-content-center mb-4">
                        <div class="col-md-8">
                            <div class="card border-success h-100">
                                <div class="card-body text-center">
                                    <i class="fas fa-shield-alt text-success fa-3x mb-3"></i>
                                    <h4>Secure Proxy Connection</h4>
                                    <?php if ($firewall['proxy_enabled'] && $firewall['proxy_port']): ?>
                                        <p class="text-success mb-3">
                                            <i class="fas fa-check-circle me-1"></i>
                                            Proxy Active on Port <?php echo $firewall['proxy_port']; ?>
                                        </p>
                                        <button class="btn btn-success btn-lg" data-fc-click="connectWithProgress">
                                            <i class="fas fa-external-link-alt me-2"></i>Connect Now
                                        </button>
                                        <br><br>
                                        <small class="text-muted">Opens firewall web interface in new window</small>
                                        <br><br>
                                        <button class="btn btn-outline-warning btn-sm" data-fc-click="removeProxy">
                                            <i class="fas fa-times me-1"></i>Disable Proxy
                                        </button>
                                    <?php else: ?>
                                        <p class="text-muted mb-3">Automatically sets up secure tunnel to firewall</p>
                                        <button class="btn btn-success btn-lg" id="setupProxyBtn" data-fc-click="setupProxyWithProgress">
                                            <i class="fas fa-rocket me-2"></i>Connect to Firewall
                                        </button>
                                        <br><br>
                                        <small class="text-muted">Creates secure nginx reverse proxy tunnel</small>
                                    <?php endif; ?>
                                </div>
                            </div>
                        </div>
                    </div>

                    <!-- Info -->
                    <div class="row mb-4">
                        <div class="col-12">
                            <div class="alert alert-info">
                                <i class="fas fa-info-circle me-2"></i>
                                <strong>Secure Access:</strong> Reverse proxy creates a secure tunnel to <?php echo htmlspecialchars($firewall['hostname']); ?> without exposing firewall ports.
                            </div>
                        </div>
                    </div>
                    
                    <div class="text-center">
                        <a href="/firewall_details.php?id=<?php echo $firewall_id; ?>" class="btn btn-outline-light btn-lg">
                            <i class="fas fa-arrow-left me-2"></i>Back to Details
                        </a>
                    </div>
                </div>
            </div>
        </div>
    </div>
</div>

<script nonce="<?= htmlspecialchars(csp_nonce()) ?>">
let progressSteps = [
    { percent: 25, icon: 'check-circle', color: 'success', text: 'Firewall status verified' },
    { percent: 50, icon: 'check-circle', color: 'success', text: 'Secure proxy configured' },
    { percent: 75, icon: 'check-circle', color: 'success', text: 'Connection established' },
    { percent: 100, icon: 'check-circle', color: 'success', text: 'Opening firewall interface...' }
];
let currentStep = 0;

function updateProgress(percent, stepIndex) {
    const progressBar = document.getElementById('progressBar');
    const progressText = document.getElementById('progressText');
    const steps = document.querySelectorAll('#progressSteps div');
    
    progressBar.style.width = percent + '%';
    progressBar.setAttribute('aria-valuenow', percent);
    progressText.textContent = percent + '%';
    
    if (stepIndex !== undefined && steps[stepIndex]) {
        const step = progressSteps[stepIndex];
        const icon = steps[stepIndex].querySelector('i');
        const text = steps[stepIndex].querySelector('span');
        
        icon.className = `fas fa-${step.icon} text-${step.color} me-2`;
        text.className = `text-${step.color}`;
        text.textContent = step.text;
    }
}

function showProgress() {
    document.getElementById('connectionOptions').style.display = 'none';
    document.getElementById('connectionProgress').style.display = 'block';
}

function hideProgress() {
    document.getElementById('connectionOptions').style.display = 'block';
    document.getElementById('connectionProgress').style.display = 'none';
    document.getElementById('progressError').style.display = 'none';
    currentStep = 0;
    updateProgress(0);
}

function showError(message) {
    document.getElementById('errorMessage').textContent = message;
    document.getElementById('progressError').style.display = 'block';
    document.getElementById('progressBar').classList.remove('progress-bar-animated');
    document.getElementById('progressBar').classList.add('bg-danger');
}

function setupProxyWithProgress() {
    showProgress();
    currentStep = 0;
    
    // Step 1: Check firewall status
    updateProgress(25, 0);
    
    const formData = new FormData();
    formData.append('firewall_id', <?php echo $firewall_id; ?>);
    formData.append('csrf_token', '<?php echo csrf_token(); ?>');
    
    setTimeout(() => {
        // Step 2: Establish SSH tunnel
        updateProgress(50, 1);
        document.getElementById('progressTitle').textContent = 'Establishing SSH Tunnel...';
        
        fetch('/api/start_ssh_tunnel.php', {
            method: 'POST',
            body: formData
        })
        .then(response => response.json())
        .then(data => {
            if (data.success || data.already_running) {
                // Step 3: Test connection
                updateProgress(75, 2);
                document.getElementById('progressTitle').textContent = 'Testing Connection...';
                
                setTimeout(() => {
                    // Step 4: Open firewall
                    updateProgress(100, 3);
                    document.getElementById('progressTitle').textContent = 'Connection Ready!';
                    
                    setTimeout(() => {
                        connectToFirewallDirect();
                        setTimeout(() => {
                            location.reload();
                        }, 1500);
                    }, 1000);
                }, 800);
            } else {
                showError('Failed to establish tunnel: ' + (data.error || 'Unknown error') + (data.hint ? '\n\n' + data.hint : ''));
                setTimeout(() => {
                    hideProgress();
                }, 5000);
            }
        })
        .catch(error => {
            console.error('Tunnel setup error:', error);
            showError('Network error occurred while setting up tunnel');
            setTimeout(() => {
                hideProgress();
            }, 3000);
        });
    }, 500);
}

async function setupProxy() {
    if ((await opnmgrConfirm('Setup secure proxy tunnel for <?php echo htmlspecialchars($firewall['hostname']); ?>?'))) {
        setupProxyWithProgress();
    }
}

async function removeProxy() {
    // The click event, captured before the confirmation dialog (window.event is gone after an await).
    const event = window.event;
    if ((await opnmgrConfirm('Remove proxy tunnel for <?php echo htmlspecialchars($firewall['hostname']); ?>?'))) {
        const btn = event.target;
        const originalText = btn.innerHTML;
        btn.disabled = true;
        btn.innerHTML = '<i class="fas fa-spinner fa-spin me-1"></i>Removing...';
        
        const formData = new FormData();
        formData.append('firewall_id', <?php echo $firewall_id; ?>);
        formData.append('csrf_token', '<?php echo csrf_token(); ?>');
        
        fetch('/api/remove_reverse_proxy.php', {
            method: 'POST',
            body: formData
        })
        .then(response => response.json())
        .then(data => {
            if (data.success) {
                alert('✅ Proxy removed successfully');
                location.reload();
            } else {
                alert('❌ Error removing proxy:\n' + (data.error || 'Unknown error'));
                btn.disabled = false;
                btn.innerHTML = originalText;
            }
        })
        .catch(error => {
            console.error('Proxy removal error:', error);
            alert('❌ Network error occurred while removing proxy');
            btn.disabled = false;
            btn.innerHTML = originalText;
        });
    }
}

function connectToFirewallDirect() {
    // Use on-demand agent proxy (scales for many firewalls)
    const proxyUrl = '/firewall_proxy.php?fw_id=<?php echo $firewall_id; ?>';
    const firewallWindow = window.open(proxyUrl, '_blank', 'width=' + screen.availWidth + ',height=' + screen.availHeight + ',left=0,top=0,resizable=yes,scrollbars=yes');
    
    if (!firewallWindow) {
        alert('❌ Popup blocked!\nPlease allow popups for this site and try again.\n\nOr manually visit: ' + proxyUrl);
    }
}

function connectToFirewall() {
    connectToFirewallDirect();
}

function connectWithProgress() {
    showProgress();
    document.getElementById('progressTitle').textContent = 'Connecting to Firewall...';
    updateProgress(25, 0);
    
    // Check if agent is online first
    fetch('/api/firewall_status.php?id=<?php echo $firewall_id; ?>')
        .then(response => response.json())
        .then(data => {
            if (data.status !== 'online') {
                showError('Firewall agent is offline. Please ensure the agent is running.');
                return;
            }
            
            updateProgress(50, 1);
            document.getElementById('progressTitle').textContent = 'Agent Ready - Establishing Connection...';
            
            setTimeout(() => {
                updateProgress(75, 2);
                document.getElementById('progressTitle').textContent = 'Opening Interface...';
                
                setTimeout(() => {
                    updateProgress(100, 3);
                    document.getElementById('progressTitle').textContent = 'Ready!';
                    connectToFirewallDirect();
                    setTimeout(() => {
                        hideProgress();
                    }, 1000);
                }, 500);
            }, 500);
        })
        .catch(error => {
            showError('Failed to check firewall status: ' + error.message);
        });
}

// Buttons name their action in data-fc-click (no inline handlers under the strict CSP). window.event is still the
// click while these run synchronously (removeProxy reads it).
(function () {
    const clickActions = {
        connectWithProgress: () => connectWithProgress(),
        removeProxy: () => removeProxy(),
        setupProxyWithProgress: () => setupProxyWithProgress(),
    };
    document.addEventListener('click', function (e) {
        const el = e.target && e.target.closest ? e.target.closest('[data-fc-click]') : null;
        const fn = el && Object.prototype.hasOwnProperty.call(clickActions, el.dataset.fcClick) ? clickActions[el.dataset.fcClick] : null;
        if (fn) { fn(el, e); }
    });
})();
</script>

<?php include __DIR__ . '/inc/footer.php'; ?>