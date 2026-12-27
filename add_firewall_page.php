<?php
require_once __DIR__ . '/inc/bootstrap.php';
require_once __DIR__ . '/inc/agent_install_ui.php';
requireLogin();
requireAdmin();

// ?firewall=N: install the agent on a firewall that already exists (linked from a
// pending firewall's page). Customer scope applies as on that page.
$enrol_fw = null;
$enrol_fw_id = (int)($_GET['firewall'] ?? 0);
if ($enrol_fw_id > 0) {
    require_firewall_scope($enrol_fw_id);
    $st = db()->prepare('SELECT id, hostname FROM firewalls WHERE id = ?');
    $st->execute([$enrol_fw_id]);
    $enrol_fw = $st->fetch(PDO::FETCH_ASSOC) ?: null;
}

include __DIR__ . '/inc/header.php';

$server_url = opnmgr_server_url();
// Shown only once the matching agent package is verified and staged; until
// then the page says why and how to fix it (inc/agent_package.php,
// inc/pfsense_agent_package.php). The key is added in the browser once issued
// (assets/js/agent_install.js).
$agent_install = agent_install_command();
$agent_install_ph = agent_install_command(['enroll_key_placeholder' => true]);
$pfsense_install = pfsense_install_command();
$pfsense_install_ph = pfsense_install_command(['enroll_key_placeholder' => true]);
$agent_import_flash = $_SESSION['agent_import_flash'] ?? null;
unset($_SESSION['agent_import_flash']);
$platforms = agent_install_platforms();
$base_shown = $server_url !== '' ? $server_url : 'https://<this manager>';
$h = fn(string $s): string => htmlspecialchars($s, ENT_QUOTES);

// Suggestions for the customer field of the agent enrollment form.
$customer_names = db()->query('SELECT name FROM customers ORDER BY name')->fetchAll(PDO::FETCH_COLUMN);

?>
<div class="container-fluid">
    <div class="row">
        <div class="col-12">
            <div class="page-header"><h1><i class="fas fa-plus-circle me-2" aria-hidden="true"></i>Add New Firewall</h1>
                <div class="page-actions"><a href="/firewalls.php" class="btn btn-secondary">
                    <i class="fas fa-arrow-left me-1"></i>Back to Firewalls
                </a><a href="#install" class="btn btn-outline-secondary ms-2"><i class="fas fa-book me-1" aria-hidden="true"></i>Install guide</a></div>
                <p class="page-description">Enrol an OPNsense, pfSense CE or pfSense Plus firewall: create it here, then run one command on the firewall. It then checks in to this installation on its own.</p>
            </div>

            <div class="row">
                <div class="col-lg-8">
                    <?php if ($enrol_fw_id > 0): ?>
                    <div class="card mb-4" id="enrolExisting">
                        <div class="card-header">
                            <h2 class="h5 mb-0"><i class="fas fa-plug me-2" aria-hidden="true"></i>Install the agent on <?php echo $enrol_fw ? $h($enrol_fw['hostname']) : 'this firewall'; ?></h2>
                        </div>
                        <div class="card-body">
                            <?php if (!$enrol_fw): ?>
                            <div class="alert alert-warning mb-0" role="alert">That firewall does not exist.</div>
                            <?php else: ?>
                            <p class="mb-2">This firewall already exists in OPNManager. Issue a fresh single-use enrollment key, then run the command for its platform on the firewall.</p>
                            <button type="button" class="btn btn-primary" id="enrolExistingBtn"
                                    data-firewall-id="<?php echo (int)$enrol_fw['id']; ?>" data-hostname="<?php echo $h((string)$enrol_fw['hostname']); ?>">
                                <i class="fas fa-key me-1" aria-hidden="true"></i>Generate enrollment key
                            </button>
                            <?php endif; ?>
                        </div>
                    </div>
                    <?php endif; ?>

                    <div class="card card mb-4">
                        <div class="card-header">
                            <h2 class="h5 mb-0"><i class="fas fa-key me-2"></i>Enroll with the OPNManager Agent (Recommended)</h2>
                        </div>
                        <div class="card-body">
                            <p>Create the firewall here, then choose its platform and run the one command shown, as root, on the firewall.
                                It installs the agent and enrolls it with the key. Nothing else has to be configured.</p>
                            <form id="agentEnrollForm" class="row g-2 mb-3">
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
                                    <button class="btn btn-primary" type="button" id="agentEnrollCopyBtn">
                                        <i class="fas fa-copy me-1"></i>Copy
                                    </button>
                                </div>
                                <p class="small text-muted mb-2">Expires <span id="agentEnrollExpires"></span>. It can be used once; a new key can be generated from the firewall's details page.</p>
                                <ul class="nav nav-tabs small mb-2" role="tablist" aria-label="Firewall platform">
                                    <?php $first = true; foreach ($platforms as $pid => [$pname]): ?>
                                    <li class="nav-item" role="presentation"><button type="button" class="nav-link<?php echo $first ? ' active' : ''; ?>" id="enroll<?php echo $pid; ?>Tab" data-bs-toggle="tab" data-bs-target="#enroll<?php echo $pid; ?>" role="tab" aria-controls="enroll<?php echo $pid; ?>" aria-selected="<?php echo $first ? 'true' : 'false'; ?>"><?php echo $h($pname); ?></button></li>
                                    <?php $first = false; endforeach; ?>
                                </ul>
                                <div class="tab-content">
                                <div class="tab-pane fade show active" id="enrollOpn" role="tabpanel" aria-labelledby="enrollOpnTab">
                                    <p class="small mb-1">As root on the OPNsense firewall (console option 8, or SSH):</p>
                                    <?php if ($agent_import_flash): ?>
                                    <div class="alert alert-<?php echo $agent_import_flash['ok'] ? 'success' : 'danger'; ?> small my-1">
                                        <?php echo htmlspecialchars($agent_import_flash['message']); ?>
                                    </div>
                                    <?php endif; ?>
                                    <?php if ($agent_install['ok']): ?>
                                    <?php echo agent_install_code_html($agent_install); ?>
                                    <div class="form-text">Agent <?php echo $h($agent_install['readiness']['version']); ?>,
                                        verified (<?php echo $h($agent_install['readiness']['source']); ?>). The installer checks this checksum before it changes anything,
                                        installs the plugin and runs its Quick Enrollment with the key. If it reports that enrollment did not complete, paste the key
                                        into <strong>Services &rarr; OPNManager Agent &rarr; Quick Enrollment</strong> and click <strong>Enroll</strong>.</div>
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
                                </div>
                                <?php foreach (['PfCe', 'PfPlus'] as $pid): ?>
                                <div class="tab-pane fade" id="enroll<?php echo $pid; ?>" role="tabpanel" aria-labelledby="enroll<?php echo $pid; ?>Tab">
                                    <p class="small mb-1">As root on the <?php echo $h($platforms[$pid][0]); ?> firewall (<strong>Diagnostics &rarr; Command Prompt</strong>, or SSH and console option 8).
                                        CE and Plus take the same agent and command. It installs the agent and enrolls it with the key; there is no GUI step.</p>
                                    <?php if ($pfsense_install['ok']): ?>
                                    <?php echo agent_install_code_html($pfsense_install, $pfsense_install_ph['command']); ?>
                                    <div class="form-text">pfSense agent <?php echo $h($pfsense_install['readiness']['version']); ?>,
                                        verified (<?php echo $h($pfsense_install['readiness']['source']); ?>). The installer checks this checksum before it changes anything.</div>
                                    <?php else: ?>
                                    <?php echo agent_install_unavailable_html($pfsense_install); ?>
                                    <?php endif; ?>
                                    <p class="small text-muted mb-0 mt-1">The firewall is read-only in OPNManager until its agent has reported the platform, and writes run only on
                                        designated lab firewalls.</p>
                                </div>
                                <?php endforeach; ?>
                                </div>
                                <p class="mt-2 mb-0"><a id="agentEnrollLink" href="#">Open the firewall's page</a> &mdash; it shows as pending until the agent enrolls.</p>
                            </div>
                            <div id="agentEnrollError" class="alert alert-danger d-none mt-2 mb-0" role="alert"></div>
                        </div>
                    </div>

                    <div class="card mb-4" id="install">
                        <div class="card-header">
                            <h2 class="h5 mb-0"><i class="fas fa-book me-2" aria-hidden="true"></i>Install the agent: guide</h2>
                        </div>
                        <div class="card-body">
                            <p class="small">The commands below show where the key goes. After <strong>Create &amp; Get Key</strong> (or <strong>Generate enrollment key</strong>
                                for an existing firewall) the commands above have the key filled in: copy those.</p>
                            <ul class="nav nav-tabs small mb-3" role="tablist" aria-label="Install guide platform">
                                <?php $first = true; foreach ($platforms as $pid => [$pname]): ?>
                                <li class="nav-item" role="presentation"><button type="button" class="nav-link<?php echo $first ? ' active' : ''; ?>" id="guide<?php echo $pid; ?>Tab" data-bs-toggle="tab" data-bs-target="#guide<?php echo $pid; ?>" role="tab" aria-controls="guide<?php echo $pid; ?>" aria-selected="<?php echo $first ? 'true' : 'false'; ?>"><?php echo $h($pname); ?></button></li>
                                <?php $first = false; endforeach; ?>
                            </ul>
                            <div class="tab-content small">
                                <div class="tab-pane fade show active" id="guideOpn" role="tabpanel" aria-labelledby="guideOpnTab">
                                    <h3 class="h6">Before you start</h3>
                                    <ul>
                                        <li>OPNsense 24.1 or later (validated on 26.7) and a root shell: the console (option 8, Shell) or SSH as root.</li>
                                        <li>Outbound HTTPS from the firewall to <code><?php echo $h($base_shown); ?></code>; no inbound port is needed.</li>
                                        <li>A manager certificate the firewall trusts (a public CA such as Let's Encrypt, or your CA imported into the firewall).</li>
                                        <li>An enrollment key: <strong>Create &amp; Get Key</strong> above. Keys are single-use and expire after 24 hours.</li>
                                    </ul>
                                    <h3 class="h6">Install and enroll</h3>
                                    <?php if ($agent_install_ph['ok']): ?>
                                    <pre class="p-2 border rounded" tabindex="0" role="region" aria-label="OPNsense install command"><?php echo $h($agent_install_ph['command']); ?></pre>
                                    <?php else: ?>
                                    <?php echo agent_install_unavailable_html($agent_install_ph); ?>
                                    <?php endif; ?>
                                    <p>The installer downloads the agent package from this manager and checks its SHA-256 before it changes anything. It installs the
                                        <strong>os-opnmanager-agent</strong> plugin (<code>/usr/local/opnsense/scripts/OPNsense/OPNManagerAgent/</code>, its pages under
                                        <strong>Services &rarr; OPNManager Agent</strong>, <code>/usr/local/etc/rc.d/opnmanager_agent</code>), enables the service, schedules
                                        a watchdog in root's crontab, and then runs the plugin's Quick Enrollment with the key, which saves the plugin's settings and starts
                                        the agent. Without a key it stops after installing; paste the key into Quick Enrollment yourself.</p>
                                    <h3 class="h6">Check it checked in</h3>
                                    <p>On the firewall: <code>service opnmanager_agent status</code> and <code>tail /var/log/opnmanager_agent.log</code>. In OPNManager the
                                        firewall leaves <em>pending</em> on <a href="/firewalls.php">Firewalls</a> within about two minutes, and its page shows the last check-in.</p>
                                    <h3 class="h6">Troubleshooting</h3>
                                    <ul>
                                        <li><strong>Certificate not trusted</strong> (fetch: certificate verify failed): give the manager a certificate from a public CA, or import its CA
                                            under <strong>System &rarr; Trust &rarr; Authorities</strong>. Do not turn verification off.</li>
                                        <li><strong>Key rejected</strong> (expired, already used, or for another manager): generate a new key on the firewall's page, then run the command again.</li>
                                        <li><strong>Cannot reach the manager</strong>: from the firewall, <code>fetch -o /dev/null <?php echo $h($base_shown); ?>/</code>. Check DNS, the
                                            default route and outbound rules.</li>
                                        <li><strong>Download failed</strong>: the package is not staged on this manager; an administrator runs <code>php scripts/stage_agent_package.php --status</code>.</li>
                                        <li><strong>Logs</strong>: <code>/var/log/opnmanager_agent.log</code> (agent), <code>/var/log/opnmanager_enrollment.log</code> (enrollment).</li>
                                    </ul>
                                    <h3 class="h6">Upgrade</h3>
                                    <p>Agent updates are offered from OPNManager (they are held until promoted). To reinstall by hand, use <strong>Reinstall at the console</strong> on the
                                        firewall's page: it keeps the firewall's identity, credentials and settings.</p>
                                    <h3 class="h6">Uninstall</h3>
                                    <pre class="p-2 border rounded" tabindex="0" role="region" aria-label="OPNsense uninstall commands">fetch -o /tmp/uninstall_opnmanager_agent.sh <?php echo $h($base_shown); ?>/downloads/plugins/uninstall_opnmanager_agent.sh
sh /tmp/uninstall_opnmanager_agent.sh --yes</pre>
                                    <p>It stops the agent and removes the plugin, its rc.d script and rc.conf entry, the watchdog, the agent's identity, credentials, state and logs,
                                        and the plugin's own section of <code>config.xml</code> (backed up first to <code>/conf/config.xml.before_opnmanager_removal</code>).
                                        The manager's SSH key that enrollment added to <code>/root/.ssh/authorized_keys</code> is left for you to remove. Then delete the firewall here.</p>
                                </div>
                                <?php foreach (['PfCe', 'PfPlus'] as $pid): ?>
                                <div class="tab-pane fade" id="guide<?php echo $pid; ?>" role="tabpanel" aria-labelledby="guide<?php echo $pid; ?>Tab">
                                    <h3 class="h6">Before you start</h3>
                                    <ul>
                                        <li><?php echo $h($platforms[$pid][0]); ?> (CE and Plus take the same agent) and a root shell: <strong>Diagnostics &rarr; Command Prompt</strong>, or SSH
                                            and console option 8 (Shell). Nothing has to be installed first: the agent uses pfSense's own PHP, <code>openssl</code>, <code>curl</code> and <code>fetch</code>.</li>
                                        <li>Outbound HTTPS from the firewall to <code><?php echo $h($base_shown); ?></code>; no inbound port is needed.</li>
                                        <li>A manager certificate the firewall trusts (a public CA, or your CA imported under <strong>System &rarr; Cert. Manager &rarr; CAs</strong>).</li>
                                        <li>An enrollment key: <strong>Create &amp; Get Key</strong> above. Keys are single-use and expire after 24 hours.</li>
                                    </ul>
                                    <h3 class="h6">Install and enroll</h3>
                                    <?php if ($pfsense_install_ph['ok']): ?>
                                    <pre class="p-2 border rounded" tabindex="0" role="region" aria-label="pfSense install command"><?php echo $h($pfsense_install_ph['command']); ?></pre>
                                    <?php else: ?>
                                    <?php echo agent_install_unavailable_html($pfsense_install_ph); ?>
                                    <?php endif; ?>
                                    <p>The installer refuses OPNsense and anything that is not pfSense, downloads the package and checks its SHA-256 before it changes anything, then
                                        installs <code>/usr/local/opnmgr/opnmgr_agent.sh</code> and <code>opnmgr_collect.php</code>, the boot script
                                        <code>/usr/local/etc/rc.d/opnmgr_agent.sh</code> (the agent runs under <code>daemon(8)</code>, which restarts it if it exits) and
                                        <code>/usr/local/etc/opnmgr_agent.conf</code>. It never edits <code>config.xml</code>, installs packages or touches rules. The agent enrolls
                                        itself with the key on its first run.</p>
                                    <h3 class="h6">Check it checked in</h3>
                                    <p>On the firewall: <code>/usr/local/etc/rc.d/opnmgr_agent.sh status</code> and <code>tail /var/log/opnmgr_agent.log</code> (look for
                                        <em>Enrolled with manager</em>). In OPNManager the firewall leaves <em>pending</em> on <a href="/firewalls.php">Firewalls</a> within about two minutes.</p>
                                    <h3 class="h6">Troubleshooting</h3>
                                    <ul>
                                        <li><strong>Certificate not trusted</strong>: give the manager a certificate from a public CA, or import its CA on the firewall. Do not turn verification off.</li>
                                        <li><strong>Key rejected</strong> (<em>Enrollment failed</em> in the log): generate a new key on the firewall's page and run the command again.</li>
                                        <li><strong>Cannot reach the manager</strong>: <code>fetch -o /dev/null <?php echo $h($base_shown); ?>/</code> from the firewall.</li>
                                        <li><strong>Download failed</strong>: the pfSense package is not staged; an administrator runs
                                            <code>php scripts/stage_agent_package.php --platform pfsense --build-local</code>.</li>
                                        <li><strong>Log</strong>: <code>/var/log/opnmgr_agent.log</code>.</li>
                                    </ul>
                                    <h3 class="h6">Upgrade</h3>
                                    <p>Run the install command again, or <strong>Reinstall at the console</strong> from the firewall's page. Identity, credentials and settings are kept.</p>
                                    <h3 class="h6">Uninstall</h3>
                                    <pre class="p-2 border rounded" tabindex="0" role="region" aria-label="pfSense uninstall command">fetch -o - <?php echo $h($base_shown); ?>/downloads/pfsense/install_opnmgr_agent_pfsense.sh | sh -s -- --uninstall</pre>
                                    <p>It stops the agent and removes its files, boot script, configuration, identity, credentials, state and logs. <code>config.xml</code> is not
                                        touched. Then delete the firewall here.</p>
                                </div>
                                <?php endforeach; ?>
                            </div>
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
                                    <li>Create the firewall and get its key</li>
                                    <li>Run the one command for its platform on the firewall</li>
                                    <li>The firewall checks in on its own within about two minutes</li>
                                </ul>
                            </div>

                            <div class="alert alert-warning">
                                <h3 class="h6"><i class="fas fa-shield-alt me-2"></i>Security Notes</h3>
                                <ul class="mb-0">
                                    <li>Each enrollment key is single-use</li>
                                    <li>Keys expire after 24 hours</li>
                                    <li>The installer checks the package against the checksum in the command</li>
                                    <li>The firewall needs outbound HTTPS only</li>
                                </ul>
                            </div>

                            <div class="alert alert-secondary">
                                <h3 class="h6"><i class="fas fa-trash-alt me-2" aria-hidden="true"></i>Agent Uninstall</h3>
                                <p class="mb-0">See <a href="#install">Uninstall</a> in the install guide for each platform.</p>
                            </div>
                        </div>
                    </div>
                </div>
            </div>
        </div>
    </div>
</div>

<script src="/assets/js/agent_install.js?v=<?php echo rawurlencode(APP_VERSION); ?>"></script>
<script nonce="<?= htmlspecialchars(csp_nonce()) ?>">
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

/** Show the key and the commands with it, for a firewall just created or already existing. */
function showEnrollment(firewallId, hostname, key) {
    document.getElementById('agentEnrollName').textContent = hostname;
    document.getElementById('agentEnrollKey').value = key.enrollment_key;
    opnmgrAgentInstall.fillInstallCommands(document.getElementById('agentEnrollResult'), key.enrollment_key);
    document.getElementById('agentEnrollExpires').textContent = new Date(key.expires_at.replace(' ', 'T')).toLocaleString();
    document.getElementById('agentEnrollLink').href = '/firewall_details.php?id=' + encodeURIComponent(firewallId);
    const result = document.getElementById('agentEnrollResult');
    result.classList.remove('d-none');
    result.scrollIntoView({behavior: 'smooth', block: 'start'});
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
        showEnrollment(created.firewall_id, created.hostname, key);
    } catch (e) {
        errorBox.textContent = 'Could not create the enrollment: ' + e.message;
        errorBox.classList.remove('d-none');
    } finally {
        btn.disabled = false;
        btn.innerHTML = originalHtml;
    }
}

async function enrolExisting(firewallId, hostname) {
    const btn = document.getElementById('enrolExistingBtn');
    const errorBox = document.getElementById('agentEnrollError');
    btn.disabled = true;
    errorBox.classList.add('d-none');
    try {
        const key = await postJson('api/enrollment_key.php', {firewall_id: firewallId});
        showEnrollment(firewallId, hostname, key);
    } catch (e) {
        errorBox.textContent = 'Could not issue a key: ' + e.message;
        errorBox.classList.remove('d-none');
    } finally {
        btn.disabled = false;
    }
}

function copyAgentEnrollKey(btn) {
    const input = document.getElementById('agentEnrollKey');
    input.select();
    navigator.clipboard.writeText(input.value).catch(() => document.execCommand('copy'));
    const originalHtml = btn.innerHTML;
    btn.innerHTML = '<i class="fas fa-check me-1"></i>Copied!';
    setTimeout(() => { btn.innerHTML = originalHtml; }, 2000);
}

// Listeners instead of inline handler attributes (strict CSP); each makes the same call the attribute did.
document.getElementById('agentEnrollForm').addEventListener('submit', event => createAgentEnrollment(event));
document.getElementById('agentEnrollCopyBtn').addEventListener('click', function () { copyAgentEnrollKey(this); });
const enrolExistingBtn = document.getElementById('enrolExistingBtn');
if (enrolExistingBtn) {
    enrolExistingBtn.addEventListener('click', () => enrolExisting(Number(enrolExistingBtn.dataset.firewallId), enrolExistingBtn.dataset.hostname));
}
</script>

<?php include __DIR__ . '/inc/footer.php'; ?>
