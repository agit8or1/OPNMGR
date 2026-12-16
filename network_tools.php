<?php
require_once __DIR__ . '/inc/firewall_policy.php';
/**
 * Network Diagnostic Tools
 * Real-time diagnostic tools using direct SSH commands
 * 
 * Tools:
 * - Ping
 * - Traceroute  
 * - Packet Capture (tcpdump)
 * - Live Log Viewer
 * - DNS Lookup
 * - Port Test
 */

require_once __DIR__ . '/inc/bootstrap.php';

// Authenticate before anything is emitted. inc/header.php starts sending the
// page, and header('Location: ...') cannot take effect once output has begun.
requireLogin();

// Get firewall ID from query string
$firewall_id = isset($_GET['firewall_id']) ? (int)$_GET['firewall_id'] : 0;

// Get firewall details
$firewall = null;
if ($firewall_id > 0) {
    require_firewall_scope($firewall_id);
    $stmt = db()->prepare("SELECT * FROM firewalls WHERE id = ?");
    $stmt->execute([$firewall_id]);
    $firewall = $stmt->fetch();
}

// Get all firewalls for dropdown
[$fwScope, $fwParams] = scope_sql('customer_id');
$stmt = db()->prepare("SELECT id, hostname, wan_ip, wan_interface_stats FROM firewalls WHERE {$fwScope} ORDER BY hostname");
$stmt->execute($fwParams);
$firewalls = $stmt->fetchAll();
// Everything that might redirect has run; start the page.
require_once __DIR__ . '/inc/header.php';
?>

<link rel="stylesheet" href="/assets/css/pages/network_tools.css?v=<?= rawurlencode(APP_VERSION) ?>">
<div class="container-fluid">
    <div class="page-header"><h1>Network Diagnostic Tools</h1>
        <p class="page-description">Real-time network diagnostic tools via SSH</p>
    </div>

    <!-- Firewall Selection -->
    <div class="row mb-4">
        <div class="col-md-6">
            <div class="card">
                <div class="card-body">
                    <h2 class="h5 card-title" id="firewallSelectLabel"><i class="fas fa-server me-2" aria-hidden="true"></i>Select Firewall</h2>
                    <select class="form-select" id="firewallSelect" aria-labelledby="firewallSelectLabel">
                        <option value="">-- Select a firewall --</option>
                        <?php foreach ($firewalls as $fw): ?>
                            <option value="<?= $fw['id'] ?>" <?= $fw['id'] == $firewall_id ? 'selected' : '' ?>>
                                <?= htmlspecialchars($fw['hostname']) ?> (<?= htmlspecialchars(firewall_wan_address($fw)) ?>)
                            </option>
                        <?php endforeach; ?>
                    </select>
                </div>
            </div>
        </div>
        
        <?php if ($firewall): ?>
        <div class="col-md-6">
            <div class="card border-primary">
                <div class="card-body">
                    <h2 class="h5 card-title text-primary"><i class="fas fa-check-circle me-2"></i>Selected Firewall</h2>
                    <p class="mb-1"><strong><?= htmlspecialchars($firewall['hostname']) ?></strong></p>
                    <p class="mb-0 text-muted">WAN IP: <?= htmlspecialchars(firewall_wan_address($firewall)) ?></p>
                </div>
            </div>
        </div>
        <?php endif; ?>
    </div>

    <?php if ($firewall): ?>
    <!-- Diagnostic Tools -->
    <div class="row">
        <!-- Ping Tool -->
        <div class="col-md-6 mb-4">
            <div class="card">
                <div class="card-header bg-primary">
                    <i class="fas fa-wifi me-2"></i>Ping
                </div>
                <div class="card-body">
                    <div class="mb-3">
                        <label for="pingTarget" class="form-label">Target Host/IP</label>
                        <input type="text" class="form-control" id="pingTarget" placeholder="8.8.8.8" value="8.8.8.8">
                    </div>
                    <div class="mb-3">
                        <label for="pingCount" class="form-label">Count</label>
                        <input type="number" class="form-control" id="pingCount" value="4" min="1" max="20">
                    </div>
                    <button class="btn btn-primary w-100" data-nt-action="ping">
                        <i class="fas fa-play me-2"></i>Run Ping
                    </button>
                </div>
            </div>
        </div>

        <!-- Traceroute Tool -->
        <div class="col-md-6 mb-4">
            <div class="card">
                <div class="card-header bg-success">
                    <i class="fas fa-route me-2"></i>Traceroute
                </div>
                <div class="card-body">
                    <div class="mb-3">
                        <label for="tracerouteTarget" class="form-label">Target Host/IP</label>
                        <input type="text" class="form-control" id="tracerouteTarget" placeholder="8.8.8.8" value="8.8.8.8">
                    </div>
                    <div class="mb-3">
                        <label for="tracerouteHops" class="form-label">Max Hops</label>
                        <input type="number" class="form-control" id="tracerouteHops" value="30" min="1" max="50">
                    </div>
                    <button class="btn btn-success w-100" data-nt-action="traceroute">
                        <i class="fas fa-play me-2"></i>Run Traceroute
                    </button>
                </div>
            </div>
        </div>

        <!-- DNS Lookup Tool -->
        <div class="col-md-6 mb-4">
            <div class="card">
                <div class="card-header bg-info">
                    <i class="fas fa-search me-2"></i>DNS Lookup
                </div>
                <div class="card-body">
                    <div class="mb-3">
                        <label for="dnsTarget" class="form-label">Domain Name</label>
                        <input type="text" class="form-control" id="dnsTarget" placeholder="google.com" value="google.com">
                    </div>
                    <div class="mb-3">
                        <label for="dnsType" class="form-label">Record Type</label>
                        <select class="form-select" id="dnsType">
                            <option value="A">A (IPv4)</option>
                            <option value="AAAA">AAAA (IPv6)</option>
                            <option value="MX">MX (Mail)</option>
                            <option value="TXT">TXT</option>
                            <option value="NS">NS (Name Server)</option>
                            <option value="ANY">ANY</option>
                        </select>
                    </div>
                    <button class="btn btn-info w-100" data-nt-action="dns">
                        <i class="fas fa-play me-2"></i>Run DNS Lookup
                    </button>
                </div>
            </div>
        </div>

        <!-- Port Test Tool -->
        <div class="col-md-6 mb-4">
            <div class="card">
                <div class="card-header bg-warning">
                    <i class="fas fa-door-open me-2"></i>Port Test
                </div>
                <div class="card-body">
                    <div class="mb-3">
                        <label for="portTestHost" class="form-label">Target Host/IP</label>
                        <input type="text" class="form-control" id="portTestHost" placeholder="google.com" value="google.com">
                    </div>
                    <div class="mb-3">
                        <label for="portTestPort" class="form-label">Port</label>
                        <input type="number" class="form-control" id="portTestPort" placeholder="80" value="80" min="1" max="65535">
                    </div>
                    <button class="btn btn-warning w-100" data-nt-action="port">
                        <i class="fas fa-play me-2"></i>Test Port
                    </button>
                </div>
            </div>
        </div>

        <!-- Live Logs -->
        <div class="col-md-12 mb-4">
            <div class="card">
                <div class="card-header bg-danger">
                    <i class="fas fa-file-alt me-2"></i>Live Log Viewer
                </div>
                <div class="card-body">
                    <div class="mb-3">
                        <label for="logFile" class="form-label">Log File</label>
                        <select class="form-select" id="logFile">
                            <option value="/var/log/filter.log">Firewall Filter Log</option>
                            <option value="/var/log/system.log">System Log</option>
                            <option value="/var/log/lighttpd.log">Web Server Log</option>
                            <option value="/var/log/dhcpd.log">DHCP Log</option>
                        </select>
                    </div>
                    <div class="mb-3">
                        <label for="logLines" class="form-label">Lines to Display</label>
                        <input type="number" class="form-control" id="logLines" value="50" min="10" max="500">
                    </div>
                    <button class="btn btn-danger w-100 mb-2" data-nt-action="log">
                        <i class="fas fa-eye me-2"></i>View Log
                    </button>
                </div>
            </div>
        </div>

        <!-- Packet Capture -->
        <div class="col-md-12 mb-4">
            <div class="card">
                <div class="card-header">
                    <i class="fas fa-network-wired me-2"></i>Packet Capture (tcpdump)
                </div>
                <div class="card-body">
                    <div class="row">
                        <div class="col-md-6 mb-3">
                            <label for="captureInterface" class="form-label">Interface</label>
                            <select class="form-select" id="captureInterface">
                                <option value="any">Any Interface</option>
                                <option value="igc0">igc0 (WAN)</option>
                                <option value="igc1">igc1</option>
                                <option value="igc2">igc2</option>
                                <option value="igc3">igc3 (LAN)</option>
                            </select>
                        </div>
                        <div class="col-md-6 mb-3">
                            <label for="captureCount" class="form-label">Packet Count</label>
                            <input type="number" class="form-control" id="captureCount" value="20" min="1" max="100">
                        </div>
                    </div>
                    <div class="mb-3">
                        <label for="captureFilter" class="form-label">Filter (optional)</label>
                        <input type="text" class="form-control" id="captureFilter" placeholder="host 8.8.8.8" value="">
                        <small class="text-muted">Examples: "port 80", "host 8.8.8.8", "icmp"</small>
                    </div>
                    <button class="btn btn-dark w-100" data-nt-action="capture">
                        <i class="fas fa-play me-2"></i>Start Capture
                    </button>
                </div>
            </div>
        </div>
    </div>

    <!-- Output Terminal -->
    <div class="row">
        <div class="col-12">
            <div class="card">
                <div class="card-header d-flex justify-content-between align-items-center">
                    <span><i class="fas fa-terminal me-2"></i>Output</span>
                    <button class="btn btn-sm btn-outline-light" data-nt-action="clear">
                        <i class="fas fa-trash me-1"></i>Clear
                    </button>
                </div>
                <div class="card-body p-0">
                    <div id="outputTerminal" class="output-terminal" role="log" aria-label="Tool output"></div>
                </div>
            </div>
        </div>
    </div>
    <?php else: ?>
    <div class="row">
        <div class="col-12">
            <div class="alert alert-info">
                <i class="fas fa-info-circle me-2"></i>Please select a firewall to use diagnostic tools.
            </div>
        </div>
    </div>
    <?php endif; ?>
</div>

<script nonce="<?= csp_nonce() ?>">
const csrfToken = '<?php echo csrf_token(); ?>';

const firewallId = <?= $firewall_id ?>;

function selectFirewall(id) {
    if (id) {
        window.location.href = '/network_tools.php?firewall_id=' + id;
    }
}

function escapeHtml(s) {
    return s.replace(/[&<>"']/g, c => ({'&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;'}[c]));
}

// Firewall output (DNS answers, log lines, tcpdump) is attacker-chosen text: it is always escaped.
function addOutput(text, type = 'info') {
    const terminal = document.getElementById('outputTerminal');
    const timestamp = new Date().toLocaleTimeString();
    const tone = type === 'error' ? 'term-error' : type === 'success' ? 'term-success' : 'term-info';
    terminal.innerHTML += `<span class="term-time">[${timestamp}]</span> <span class="${tone}">${escapeHtml(String(text))}</span>\n`;
    terminal.scrollTop = terminal.scrollHeight;
}

function clearOutput() {
    document.getElementById('outputTerminal').innerHTML = '';
    addOutput('Terminal cleared', 'info');
}

function runDiagnostic(tool, params) {
    addOutput(`Running ${tool}...`, 'info');
    
    fetch('/api/run_diagnostic.php', {
        method: 'POST',
        headers: {'X-CSRF-Token': csrfToken, 'Content-Type': 'application/json'},
        body: JSON.stringify({
            firewall_id: firewallId,
            tool: tool,
            params: params
        })
    })
    .then(response => response.json())
    .then(data => {
        if (data.success) {
            addOutput(`\n${data.output}`, 'success');
        } else {
            addOutput(`Error: ${data.error}`, 'error');
        }
    })
    .catch(error => {
        addOutput(`Error: ${error}`, 'error');
    });
}

function runPing() {
    const target = document.getElementById('pingTarget').value;
    const count = document.getElementById('pingCount').value;
    if (!target) {
        addOutput('Please enter a target', 'error');
        return;
    }
    runDiagnostic('ping', {target, count});
}

function runTraceroute() {
    const target = document.getElementById('tracerouteTarget').value;
    const hops = document.getElementById('tracerouteHops').value;
    if (!target) {
        addOutput('Please enter a target', 'error');
        return;
    }
    runDiagnostic('traceroute', {target, hops});
}

function runDNSLookup() {
    const target = document.getElementById('dnsTarget').value;
    const type = document.getElementById('dnsType').value;
    if (!target) {
        addOutput('Please enter a domain', 'error');
        return;
    }
    runDiagnostic('dns', {target, type});
}

function runPortTest() {
    const host = document.getElementById('portTestHost').value;
    const port = document.getElementById('portTestPort').value;
    if (!host || !port) {
        addOutput('Please enter host and port', 'error');
        return;
    }
    runDiagnostic('port', {host, port});
}

function viewLog() {
    const logFile = document.getElementById('logFile').value;
    const lines = document.getElementById('logLines').value;
    runDiagnostic('log', {file: logFile, lines: lines});
}

function runPacketCapture() {
    const iface = document.getElementById('captureInterface').value;
    const count = document.getElementById('captureCount').value;
    const filter = document.getElementById('captureFilter').value;
    runDiagnostic('tcpdump', {interface: iface, count: count, filter: filter});
}

// Wired here, not with onchange=/onclick=: the strict Content-Security-Policy runs no inline handlers.
document.getElementById('firewallSelect').addEventListener('change', function() { selectFirewall(this.value); });
document.querySelectorAll('[data-nt-action]').forEach(btn => {
    btn.addEventListener('click', function() {
        ({ping: runPing, traceroute: runTraceroute, dns: runDNSLookup, port: runPortTest, log: viewLog,
          capture: runPacketCapture, clear: clearOutput})[this.dataset.ntAction]();
    });
});

// Initial message
if (firewallId > 0) {
    addOutput('Network diagnostic tools ready. Select a tool to begin.', 'success');
}
</script>


<?php require_once __DIR__ . '/inc/footer.php'; ?>
