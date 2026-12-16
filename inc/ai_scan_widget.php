<?php /** @var int $firewall_id set by the including firewall page */ ?>
<!-- AI Scan Widget for Firewall Detail Pages (styles: assets/css/pages/ai_scan_widget.css) -->
<link rel="stylesheet" href="/assets/css/pages/ai_scan_widget.css?v=<?= rawurlencode(defined('APP_VERSION') ? APP_VERSION : '1') ?>">
<div class="ai-scan-widget mt-3">
    <div class="asw-panel">
        <div class="d-flex justify-content-between align-items-center">
            <div>
                <h4 class="mb-1"><i class="fa fa-brain me-2"></i> AI Security Analysis</h4>
                <p class="mb-0 text-md">Analyze this firewall's configuration with AI</p>
            </div>
            <div>
                <button type="button" class="btn btn-light fw-semibold" id="aiScanOpenBtn" data-firewall-id="<?= (int)$firewall_id ?>">
                    <i class="fa fa-play me-2"></i> Run AI Scan
                </button>
            </div>
        </div>
        
        <?php
        // Get last scan info
        $last_scan = db()->prepare("SELECT * FROM ai_scan_reports WHERE firewall_id = ? ORDER BY created_at DESC LIMIT 1");
        $last_scan->execute([(int)$firewall_id]);
        $last_scan_data = $last_scan->fetch();
        ?>
        
        <?php if ($last_scan_data): ?>
            <div class="mt-3 pt-3 border-top-subtle">
                <div class="d-flex gap-3 text-sm">
                    <div>
                        <strong>Last Scan:</strong> <?= date('M j, Y', strtotime($last_scan_data['created_at'])) ?>
                    </div>
                    <div>
                        <strong>Grade:</strong> <?= htmlspecialchars($last_scan_data['overall_grade']) ?>
                    </div>
                    <div>
                        <strong>Score:</strong> <?= (int)$last_scan_data['security_score'] ?>/100
                    </div>
                    <div>
                        <a href="/ai_reports.php?report_id=<?= (int)$last_scan_data['id'] ?>" class="text-ink text-decoration-underline">
                            View Report <i class="fa fa-arrow-right ms-1"></i>
                        </a>
                    </div>
                </div>
            </div>
        <?php endif; ?>
    </div>
</div>

<!-- AI Scan Modal (display is switched by the script below) -->
<div id="aiScanModal" class="modal asw-modal" style="display: none;" role="dialog" aria-modal="true" aria-labelledby="aiScanModal-title">
    <div class="modal-content asw-modal-content">
        <div class="asw-modal-head">
            <h3 class="m-0 text-info" id="aiScanModal-title"><i class="fa fa-brain me-2" aria-hidden="true"></i> AI Security Scan</h3>
            <button type="button" id="aiScanCloseBtn" class="asw-close cursor-pointer" aria-label="Close">&times;</button>
        </div>
        
        <div id="scanForm">
            <div class="mb-3">
                <label class="form-label" for="aiProvider">AI Provider *</label>
                <select id="aiProvider" class="form-select">
                    <option value="">Select Provider</option>
                    <?php
                    $providers = db()->query("SELECT * FROM ai_settings WHERE is_active = TRUE ORDER BY provider ASC")->fetchAll();
                    foreach ($providers as $prov):
                    ?>
                        <option value="<?= htmlspecialchars($prov['provider']) ?>">
                            <?= htmlspecialchars(ucfirst($prov['provider'])) ?> (<?= htmlspecialchars($prov['model']) ?>)
                        </option>
                    <?php endforeach; ?>
                </select>
            </div>
            
            <div class="mb-3">
                <label class="form-label" for="scanType">Scan Type *</label>
                <select id="scanType" class="form-select">
                    <option value="config_with_logs" selected>Configuration + Log Analysis</option>
                    <option value="config_only">Configuration Only</option>
                </select>
            </div>
            
            <div class="alert alert-info">
                <p class="mb-0">
                    <i class="fa fa-info-circle me-2"></i>
                    AI will analyze your firewall configuration and recent log files to provide security recommendations, identify active threats, and suggest improvements.
                </p>
            </div>
            
            <button type="button" id="aiScanStartBtn" class="btn btn-primary w-100">
                <i class="fa fa-play me-2"></i> Start Scan
            </button>
        </div>
        
        <div id="scanProgress" style="display: none;">
            <div class="text-center py-5">
                <i class="fa fa-spinner fa-spin icon-xl text-info mb-3"></i>
                <h4 class="text-info mb-2">Analyzing Configuration...</h4>
                <p class="text-muted m-0">This may take 30-60 seconds</p>
                <div id="scanStatus" class="mt-3 text-success" role="status"></div>
            </div>
        </div>
        
        <div id="scanResult" style="display: none;"></div>
    </div>
</div>

<script nonce="<?= csp_nonce() ?>">
let currentFirewallId = null;

let aiScanOpener = null;
function showAIScanModal(firewallId) {
    currentFirewallId = firewallId;
    aiScanOpener = document.activeElement;
    document.getElementById('aiScanModal').style.display = 'block';
    document.getElementById('scanForm').style.display = 'block';
    document.getElementById('scanProgress').style.display = 'none';
    document.getElementById('scanResult').style.display = 'none';
    const first = document.querySelector('#scanForm select, #scanForm input, #scanForm button');
    if (first) { first.focus(); }
}

function closeAIScanModal() {
    document.getElementById('aiScanModal').style.display = 'none';
    if (aiScanOpener && document.contains(aiScanOpener)) { aiScanOpener.focus(); }
    aiScanOpener = null;
}

document.addEventListener('keydown', function (e) {
    if (e.key === 'Escape' && document.getElementById('aiScanModal').style.display === 'block') { closeAIScanModal(); }
});

function startAIScan() {
    const provider = document.getElementById('aiProvider').value;
    const scanType = document.getElementById('scanType').value;
    
    if (!provider) {
        alert('Please select an AI provider');
        return;
    }
    
    // Show progress
    document.getElementById('scanForm').style.display = 'none';
    document.getElementById('scanProgress').style.display = 'block';
    
    // Call API
    fetch('/api/ai_scan.php', {
        method: 'POST',
        headers: {
            'Content-Type': 'application/json'
        },
        body: JSON.stringify({
            firewall_id: currentFirewallId,
            provider: provider,
            scan_type: scanType
        })
    })
    .then(response => response.json())
    .then(data => {
        if (data.success) {
            // Show success
            document.getElementById('scanProgress').style.display = 'none';
            document.getElementById('scanResult').style.display = 'block';
            document.getElementById('scanResult').innerHTML = `
                <div class="text-center p-3">
                    <i class="fa fa-check-circle icon-hero text-success mb-3"></i>
                    <h4 class="text-success mb-3">Scan Complete!</h4>
                    <div class="surface-sunken my-3">
                        <div class="asw-result-grid">
                            <div>
                                <div class="text-muted text-xs">Grade</div>
                                <div class="asw-big text-info">${data.data.grade}</div>
                            </div>
                            <div>
                                <div class="text-muted text-xs">Score</div>
                                <div class="asw-big text-info">${data.data.score}/100</div>
                            </div>
                            <div>
                                <div class="text-muted text-xs">Risk Level</div>
                                <div class="asw-mid text-warning text-uppercase">${data.data.risk_level}</div>
                            </div>
                            <div>
                                <div class="text-muted text-xs">Findings</div>
                                <div class="asw-mid text-warning">${data.data.findings_count}</div>
                            </div>
                        </div>
                    </div>
                    <a href="/ai_reports.php?report_id=${data.data.report_id}" class="btn btn-primary mt-2">
                        <i class="fa fa-file-alt me-2"></i> View Full Report
                    </a>
                </div>
            `;
        } else {
            // Show error
            document.getElementById('scanProgress').style.display = 'none';
            document.getElementById('scanResult').style.display = 'block';
            document.getElementById('scanResult').innerHTML = `
                <div class="text-center p-3">
                    <i class="fa fa-exclamation-triangle icon-hero text-danger mb-3"></i>
                    <h4 class="text-danger mb-3">Scan Failed</h4>
                    <p class="text-muted">${data.error}</p>
                    <button type="button" data-ai-scan-retry class="btn btn-secondary mt-2">
                        Try Again
                    </button>
                </div>
            `;
        }
    })
    .catch(error => {
        document.getElementById('scanProgress').style.display = 'none';
        document.getElementById('scanResult').style.display = 'block';
        document.getElementById('scanResult').innerHTML = `
            <div class="text-center p-3">
                <i class="fa fa-times-circle icon-hero text-danger mb-3"></i>
                <h4 class="text-danger">Error</h4>
                <p class="text-muted">${error.message}</p>
            </div>
        `;
    });
}

document.getElementById('aiScanOpenBtn').addEventListener('click', function () {
    showAIScanModal(parseInt(this.dataset.firewallId, 10));
});
document.getElementById('aiScanCloseBtn').addEventListener('click', function () { closeAIScanModal(); });
document.getElementById('aiScanStartBtn').addEventListener('click', function () { startAIScan(); });
document.getElementById('scanResult').addEventListener('click', function (e) {
    if (e.target.closest('[data-ai-scan-retry]')) {
        closeAIScanModal();
        showAIScanModal(currentFirewallId);
    }
});

// Close modal when clicking outside
window.onclick = function(event) {
    if (event.target.id === 'aiScanModal') {
        closeAIScanModal();
    }
}
</script>
