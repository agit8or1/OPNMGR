<?php
require_once __DIR__ . '/inc/bootstrap.php';
require_once __DIR__ . '/inc/agent_package.php';
require_once __DIR__ . '/inc/pfsense_agent_package.php';
requireLogin();
requireAdmin();

include __DIR__ . '/inc/header.php';

$server_url = opnmgr_server_url();
// Shown only once the matching agent package is verified and staged; until
// then the page says why and how to fix it (inc/agent_package.php).
$agent_install = agent_install_command();
$agent_import_flash = $_SESSION['agent_import_flash'] ?? null;
unset($_SESSION['agent_import_flash']);
// The pfSense agent: same readiness rule, its own package (inc/pfsense_agent_package.php).
// The enrollment key is appended in the browser once it has been issued.
$pfsense_install = pfsense_install_command();
// Shown until the key is issued; the placeholder is single-quoted text the installer refuses as a key.
$pfsense_install_shown = pfsense_install_command(['enroll_key_placeholder' => true]);
$pfsense_editions = ['Ce' => 'pfSense CE', 'Plus' => 'pfSense Plus'];

// Suggestions for the customer field of the agent enrollment form.
$customer_names = db()->query('SELECT name FROM customers ORDER BY name')->fetchAll(PDO::FETCH_COLUMN);

?>
<div class="container-fluid">
    <div class="row">
        <div class="col-12">
            <div class="page-header"><h1><i class="fas fa-plus-circle me-2" aria-hidden="true"></i>Add New Firewall</h1>
                <div class="page-actions"><a href="/firewalls.php" class="btn btn-secondary">
                    <i class="fas fa-arrow-left me-1"></i>Back to Firewalls
                </a></div>
                <p class="page-description">Enrol an OPNsense, pfSense CE or pfSense Plus firewall with the agent; it then checks in to this installation on its own.</p>
            </div>

            <div class="row">
                <div class="col-lg-8">
                    <div class="card card mb-4">
                        <div class="card-header">
                            <h2 class="h5 mb-0"><i class="fas fa-key me-2"></i>Enroll with the OPNManager Agent Plugin (Recommended)</h2>
                        </div>
                        <div class="card-body">
                            <p>Create the firewall here, then choose its platform. OPNsense: install the agent plugin and paste the enrollment key into it. pfSense CE or Plus: run the one command shown, which installs the agent and enrolls it with the key.</p>
                            <form id="agentEnrollForm" class="row g-2 mb-3" onsubmit="createAgentEnrollment(event)">
                                <div class="col-md-5">
                                    <label class="form-label" for="enrollHostname">Firewall name</label>
                                    <input type="text" class="form-control" id="enrollHostname" maxlength="255" required placeholder="e.g. branch-office-fw">
                                </div>
                                <div class="col-md-4">
                                    <label class="form-label" for="enrollCustomer">Customer (optional)</label>
                                    <input type="text" class="form-control" id="enrollCustomer" maxlength="128" list="enrollCustomerList">
                                    <datalist id="enrollCustomerList">
                                        <?php foreach ($customer_names as $name): ?>
                                        <option value="<?php echo htmlspecialchars($name); ?>">
                                        <?php endforeach; ?>
                                    </datalist>
                                </div>
                                <div class="col-md-3 d-flex align-items-end">
                                    <button type="submit" class="btn btn-success w-100" id="agentEnrollBtn">
                                        <i class="fas fa-plus me-1"></i>Create &amp; Get Key
                                    </button>
                                </div>
                            </form>

                            <div id="agentEnrollResult" class="d-none">
                                <label class="form-label" for="agentEnrollKey">Enrollment key for <strong id="agentEnrollName"></strong>:</label>
                                <div class="input-group mb-2">
                                    <input type="text" id="agentEnrollKey" class="form-control font-monospace" readonly>
                                    <button class="btn btn-primary" type="button" onclick="copyAgentEnrollKey(this)">
                                        <i class="fas fa-copy me-1"></i>Copy
                                    </button>
                                </div>
                                <p class="small text-muted mb-2">Expires <span id="agentEnrollExpires"></span>. It can be used once; a new key can be generated from the firewall's details page.</p>
                                <ul class="nav nav-tabs small mb-2" role="tablist" aria-label="Firewall platform">
                                    <li class="nav-item" role="presentation"><button type="button" class="nav-link active" id="enrollOpnTab" data-bs-toggle="tab" data-bs-target="#enrollOpn" role="tab" aria-controls="enrollOpn" aria-selected="true">OPNsense</button></li>
                                    <?php foreach ($pfsense_editions as $ed => $edName): ?>
                                    <li class="nav-item" role="presentation"><button type="button" class="nav-link" id="enrollPf<?php echo $ed; ?>Tab" data-bs-toggle="tab" data-bs-target="#enrollPf<?php echo $ed; ?>" role="tab" aria-controls="enrollPf<?php echo $ed; ?>" aria-selected="false"><?php echo htmlspecialchars($edName); ?></button></li>
                                    <?php endforeach; ?>
                                </ul>
                                <div class="tab-content">
                                <div class="tab-pane fade show active" id="enrollOpn" role="tabpanel" aria-labelledby="enrollOpnTab">
                                <ol class="mb-0">
                                    <li>Install the agent plugin from a shell on the firewall:
                                        <?php if ($agent_import_flash): ?>
                                        <div class="alert alert-<?php echo $agent_import_flash['ok'] ? 'success' : 'danger'; ?> small my-1">
                                            <?php echo htmlspecialchars($agent_import_flash['message']); ?>
                                        </div>
                                        <?php endif; ?>
                                        <?php if ($agent_install['ok']): ?>
                                        <code class="d-block p-2 my-1 border rounded"><?php echo htmlspecialchars($agent_install['command']); ?></code>
                                        <button class="btn btn-sm btn-outline-secondary" type="button" onclick="copyInstallCmd(this)"><i class="fas fa-copy me-1" aria-hidden="true"></i>Copy</button>
                                        <div class="form-text">Agent <?php echo htmlspecialchars($agent_install['readiness']['version']); ?>,
                                            verified (<?php echo htmlspecialchars($agent_install['readiness']['source']); ?>). The installer checks this checksum before it changes anything.</div>
                                        <?php else: ?>
                                        <?php echo agent_install_unavailable_html($agent_install); ?>
                                        <?php if ($agent_install['code'] !== 'manager_url'): ?>
                                        <form method="post" action="/api/agent_package_import.php" enctype="multipart/form-data" class="row g-2 align-items-end mb-2">
                                            <input type="hidden" name="csrf" value="<?php echo htmlspecialchars(csrf_token()); ?>">
                                            <div class="col-md-5">
                                                <label class="form-label small mb-0" for="agentPkg"><?php echo htmlspecialchars(agent_package_name(agent_expected_version())); ?></label>
                                                <input class="form-control form-control-sm" type="file" id="agentPkg" name="package" accept=".gz" required>
                                            </div>
                                            <div class="col-md-5">
                                                <label class="form-label small mb-0" for="agentRec"><?php echo htmlspecialchars(agent_release_record_name(agent_expected_version())); ?></label>
                                                <input class="form-control form-control-sm" type="file" id="agentRec" name="record" accept=".json" required>
                                            </div>
                                            <div class="col-md-2 d-grid">
                                                <button class="btn btn-sm btn-outline-primary" type="submit">Verify &amp; stage</button>
                                            </div>
                                        </form>
                                        <?php endif; ?>
                                        <?php endif; ?>
                                    </li>
                                    <li>On OPNsense, go to <strong>Services &rarr; OPNManager Agent</strong>.</li>
                                    <li>Paste the key into <strong>Quick Enrollment</strong> and click <strong>Enroll</strong>.</li>
                                </ol>
                                </div>
                                <?php foreach ($pfsense_editions as $ed => $edName): ?>
                                <div class="tab-pane fade" id="enrollPf<?php echo $ed; ?>" role="tabpanel" aria-labelledby="enrollPf<?php echo $ed; ?>Tab">
                                <p class="small mb-1"><?php echo htmlspecialchars($edName); ?> uses a separate agent (no OPNsense plugin, configd or Python);
                                    CE and Plus take the same command. Run it as root from <strong>Diagnostics &rarr; Command Prompt</strong>
                                    or an SSH shell (console option 8). It enrolls the firewall with the key above; there is no GUI step.</p>
                                <?php if ($pfsense_install['ok']): ?>
                                <code class="d-block p-2 my-1 border rounded" data-pfsense-install-cmd="<?php echo $ed; ?>"><?php echo htmlspecialchars($pfsense_install_shown['command']); ?></code>
                                <button class="btn btn-sm btn-outline-secondary" type="button" onclick="copyInstallCmd(this)"><i class="fas fa-copy me-1" aria-hidden="true"></i>Copy</button>
                                <div class="form-text">pfSense agent <?php echo htmlspecialchars($pfsense_install['readiness']['version']); ?>,
                                    verified (<?php echo htmlspecialchars($pfsense_install['readiness']['source']); ?>). The installer checks this checksum before it changes anything.</div>
                                <?php else: ?>
                                <?php echo agent_install_unavailable_html($pfsense_install); ?>
                                <?php endif; ?>
                                <p class="small text-muted mb-0 mt-1">Not yet run on a real pfSense device: pfSense support is tested with stubs and fixtures only.
                                    The firewall is read-only in OPNManager until its agent has reported the platform, and writes run only on
                                    designated lab firewalls; see <a href="/platform_compatibility.php">Compatibility</a>.</p>
                                </div>
                                <?php endforeach; ?>
                                </div>
                                <p class="mt-2 mb-0"><a id="agentEnrollLink" href="#">Open the firewall's page</a> &mdash; it shows as pending until the agent enrolls.</p>
                            </div>
                            <div id="agentEnrollError" class="alert alert-danger d-none mt-2 mb-0"></div>
                        </div>
                    </div>

                    <div class="card card">
                        <div class="card-header">
                            <h2 class="h5 mb-0"><i class="fas fa-terminal me-2"></i>Legacy Enrollment Script (retired)</h2>
                        </div>
                        <div class="card-body">
                            <p class="text-muted mb-0">The one-command shell enrollment script has been retired: it never installed a working agent.
                                Use the agent plugin and its enrollment key above.</p>
                        </div>
                    </div>
                </div>

                <div class="col-lg-4">
                    <div class="card card">
                        <div class="card-header">
                            <h2 class="h5 mb-0"><i class="fas fa-info-circle me-2"></i>Quick Info</h2>
                        </div>
                        <div class="card-body">
                            <div class="alert alert-info">
                                <h3 class="h6"><i class="fas fa-clock me-2"></i>Process Overview</h3>
                                <ul class="mb-0">
                                    <li>Create the firewall, then paste its key into the agent plugin</li>
                                    <li>The firewall checks in on its own</li>
                                    <li>No manual configuration needed</li>
                                    <li>Secure token-based authentication</li>
                                </ul>
                            </div>

                            <div class="alert alert-warning">
                                <h3 class="h6"><i class="fas fa-shield-alt me-2"></i>Security Notes</h3>
                                <ul class="mb-0">
                                    <li>Each enrollment key is single-use</li>
                                    <li>Keys expire after 24 hours</li>
                                    <li>All communication is encrypted</li>
                                    <li>No sensitive data is stored</li>
                                </ul>
                            </div>

                            <div class="alert alert-danger">
                                <h3 class="h6"><i class="fas fa-trash-alt me-2"></i>Agent Uninstall</h3>
                                <p class="mb-1">To uninstall the agent from a firewall, run these commands on the firewall:</p>
                                <code class="d-block p-2 border rounded mb-2 text-mono">
                                    service opnagent stop<br>
                                    pkg remove opnagent<br>
                                    rm -rf /usr/local/opnsense/scripts/opnagent<br>
                                    rm -f /usr/local/etc/rc.d/opnagent<br>
                                </code>
                                <small class="text-muted">Note: This will completely remove the agent and all associated files.</small>
                            </div>
                        </div>
                    </div>
                </div>
            </div>
        </div>
    </div>
</div>

<script>
const csrfToken = '<?php echo csrf_token(); ?>';

async function postJson(url, body) {
    const response = await fetch(url, {
        method: 'POST',
        headers: {'Content-Type': 'application/json', 'X-CSRF-Token': csrfToken},
        body: JSON.stringify(Object.assign({csrf: csrfToken}, body))
    });
    const data = await response.json().catch(() => ({}));
    if (!response.ok || !data.success) {
        throw new Error(data.message || ('HTTP ' + response.status));
    }
    return data;
}

async function createAgentEnrollment(event) {
    event.preventDefault();
    const btn = document.getElementById('agentEnrollBtn');
    const errorBox = document.getElementById('agentEnrollError');
    const originalHtml = btn.innerHTML;
    btn.disabled = true;
    btn.innerHTML = '<i class="fas fa-spinner fa-spin me-1"></i>Creating...';
    errorBox.classList.add('d-none');

    try {
        const created = await postJson('api/create_firewall_for_enrollment.php', {
            hostname: document.getElementById('enrollHostname').value.trim(),
            customer_group: document.getElementById('enrollCustomer').value.trim()
        });
        const key = await postJson('api/enrollment_key.php', {firewall_id: created.firewall_id});

        document.getElementById('agentEnrollName').textContent = created.hostname;
        document.getElementById('agentEnrollKey').value = key.enrollment_key;
        // Base64 characters only, single-quoted: nothing in a key can reach the shell as syntax.
        const pfEnv = <?php echo json_encode($pfsense_install['env'], JSON_HEX_TAG | JSON_HEX_AMP | JSON_HEX_APOS | JSON_HEX_QUOT); ?>;
        const pfFetch = <?php echo json_encode($pfsense_install['fetch'], JSON_HEX_TAG | JSON_HEX_AMP | JSON_HEX_APOS | JSON_HEX_QUOT); ?>;
        document.querySelectorAll('[data-pfsense-install-cmd]').forEach(function (el) {
            el.textContent = pfFetch + ' | env ' + pfEnv.join(' ')
                + " OPNMGR_ENROLL_KEY='" + key.enrollment_key.replace(/[^A-Za-z0-9+\/=]/g, '') + "' sh";
        });
        document.getElementById('agentEnrollExpires').textContent = new Date(key.expires_at.replace(' ', 'T')).toLocaleString();
        document.getElementById('agentEnrollLink').href = '/firewall_details.php?id=' + encodeURIComponent(created.firewall_id);
        document.getElementById('agentEnrollResult').classList.remove('d-none');
    } catch (e) {
        errorBox.textContent = 'Could not create the enrollment: ' + e.message;
        errorBox.classList.remove('d-none');
    } finally {
        btn.disabled = false;
        btn.innerHTML = originalHtml;
    }
}

function copyInstallCmd(btn) {
    const text = btn.previousElementSibling.textContent;
    navigator.clipboard.writeText(text).catch(() => {});
    const originalHtml = btn.innerHTML;
    btn.innerHTML = '<i class="fas fa-check me-1" aria-hidden="true"></i>Copied!';
    setTimeout(() => { btn.innerHTML = originalHtml; }, 2000);
}

function copyAgentEnrollKey(btn) {
    const input = document.getElementById('agentEnrollKey');
    input.select();
    navigator.clipboard.writeText(input.value).catch(() => document.execCommand('copy'));
    const originalHtml = btn.innerHTML;
    btn.innerHTML = '<i class="fas fa-check me-1"></i>Copied!';
    setTimeout(() => { btn.innerHTML = originalHtml; }, 2000);
}
</script>

<?php include __DIR__ . '/inc/footer.php'; ?>
