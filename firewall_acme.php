<?php
/**
 * Firewall certificates through ACME (roadmap cert.firewall_acme): configure the OPNsense ACME client plugin
 * (os-acme-client) on one firewall to issue and renew its certificate, through the policy pipeline.
 *
 *   GET   ?firewall_id=N        plugin presence (from the newest backup), the configuration in force, the certificates
 *                               the agent reports with their expiry, and the form
 *   POST  action=preview        validate and show what would change in the plugin's configuration; nothing is saved
 *   POST  action=save           save as a new revision of the firewall's ACME template and plan a deployment
 *   POST  action=remove         plan removing OPNManager's ACME objects (issued certificates stay on the firewall)
 *
 * DNS provider credentials are never shown again, not even after a failed or previewed submit. Nothing reaches the
 * firewall until the deployment is approved and applied on the policy deployment page, which applies only to
 * designated lab firewalls while policy.apply is untested.
 */
require_once __DIR__ . '/inc/bootstrap.php';
require_once __DIR__ . '/inc/cert/firewall_acme.php';
require_permission('cert.manage');

$h = fn($v) => htmlspecialchars((string)$v, ENT_QUOTES, 'UTF-8');
$fid = (int)($_POST['firewall_id'] ?? $_GET['firewall_id'] ?? 0);
require_firewall_scope($fid);
$fw = platform_firewall($fid);
if (!$fw) {
    http_response_code(404);
    exit('Firewall not found');
}
$errors = [];
$warnings = [];
$changes = [];
$depId = 0;
$posted = null;
$action = (string)($_POST['action'] ?? '');
if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    if (!csrf_verify($_POST['csrf'] ?? '')) {
        $errors = ['Invalid CSRF token. Reload the page and try again.'];
    } elseif (!in_array($action, ['preview', 'save', 'remove'], true)) {
        $errors = ['Unknown action'];
    } else {
        $remove = $action === 'remove';
        $val = firewall_acme_validate($fw, $_POST, $remove);
        $warnings = $val['warnings'];
        $changes = $val['changes'];
        $posted = $remove ? null : ($val['values'] ?: null);
        if ($action !== 'preview' && $val['ok']) {
            $r = firewall_acme_save($fw, $_POST, $remove);
            $errors = $r['errors'];
            $depId = (int)$r['deployment_id'];
        } else {
            $errors = $val['errors'];
        }
    }
}
$state = firewall_acme_state($fw);
$cur = firewall_acme_current($fw);
$c = $cur['component'] && empty($cur['component']['removed']) ? $cur['component'] : null;
$providers = policy_acme_providers();
$keyTypes = policy_acme_key_types();
// Form values: what was posted (never a credential), else the configuration in force, else defaults.
$v = ['environment' => 'staging', 'email' => '', 'domains' => [], 'validation' => 'http01', 'dns_provider' => '', 'dns_sleep' => 0,
      'key_type' => 'ec256', 'renew_days' => 60, 'restart_gui' => true];
if ($c) {
    $v = array_intersect_key($c, $v) + $v;
}
if ($posted) {
    $v = ['domains' => $posted['domains'] ?? $posted['domains_raw']] + array_intersect_key($posted, $v) + $v;
}
$reported = firewall_acme_reported($fw, $c['domains'] ?? []);
$hasStoredCreds = $c && ($c['validation'] ?? '') === 'dns01' && (int)($c['secret_id'] ?? 0) > 0;
$isLab = in_array($fid, platform_lab_firewall_ids(), true);
header('Cache-Control: no-store, max-age=0');
$page_title = 'Firewall certificate (ACME)';
include __DIR__ . '/inc/header.php';
?>
<div class="page-header">
  <h1>Firewall certificate (ACME) <span class="text-muted fw-normal">· <?= $h($fw['hostname']) ?></span></h1>
  <div class="page-actions"><a class="btn btn-secondary" href="/firewall_health.php?firewall=<?= $fid ?>"><i class="fas fa-arrow-left" aria-hidden="true"></i>Back to health</a></div>
</div>
<p class="page-description">Issue and renew this firewall's certificate with the ACME client plugin on the firewall. OPNManager configures the
  plugin through a reviewed deployment; the firewall creates its own key and talks to the certificate authority itself.</p>
<?php if ($errors): ?>
  <div class="alert alert-<?= $depId ? 'warning' : 'danger' ?>" role="alert"><?= $depId ? 'Saved, but the deployment could not be planned cleanly:' : 'Nothing was changed:' ?>
    <ul class="mb-0"><?php foreach ($errors as $e): ?><li><?= $h($e) ?></li><?php endforeach; ?></ul></div>
<?php endif; ?>
<?php if ($warnings && !$errors): ?>
  <div class="alert alert-warning" role="status"><ul class="mb-0"><?php foreach ($warnings as $w): ?><li><?= $h($w) ?></li><?php endforeach; ?></ul></div>
<?php endif; ?>
<?php if ($changes && !$errors): ?>
<div class="card mb-3"><div class="card-body">
  <h2 class="section-title"><?= $depId ? 'Planned changes' : 'Preview: what would change' ?></h2>
  <div class="table-responsive" role="region" aria-label="Changes to the ACME client configuration" tabindex="0">
    <table class="table table-sm mb-0"><thead><tr><th scope="col">Change</th><th scope="col">Object</th><th scope="col">Details</th></tr></thead><tbody>
    <?php foreach ($changes as $ch): ?>
      <tr><td><span class="status-badge tone-neutral"><?= $h($ch['op']) ?></span></td><td class="small"><?= $h($ch['identity']) ?></td>
        <td class="small font-monospace"><?php if ($ch['fields']): foreach ($ch['fields'] as $f => [$from, $to]): ?>
          <div><?= $h($f) ?>: <span class="text-danger"><?= $h($from ?? '-') ?></span> &rarr; <span class="text-success"><?= $h($to ?? '-') ?></span></div>
        <?php endforeach; else: ?><?= $h(json_encode($ch['object'], JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE)) ?><?php endif; ?></td></tr>
    <?php endforeach; ?>
    </tbody></table>
  </div>
  <?php if (!$depId && ($v['validation'] ?? '') === 'dns01'): ?><p class="small text-muted mt-2 mb-0">DNS provider credentials are not sent back to this page: enter them again to save, or leave them empty to keep the stored ones.</p><?php endif; ?>
</div></div>
<?php endif; ?>
<?php if ($depId): ?>
<div class="card mb-3"><div class="card-body">
  <h2 class="section-title">Next: approve and apply</h2>
  <p class="mb-2">The configuration is planned as deployment #<?= $depId ?>. Nothing reaches the firewall until an administrator approves and applies it, with a fresh
    backup and automatic rollback<?= $isLab ? '' : '. This firewall is not a designated lab device, so the plan is preview-only for now' ?>.</p>
  <a class="btn btn-primary" href="/policy_deploy.php?id=<?= $depId ?>"><i class="fas fa-list-check" aria-hidden="true"></i>Review the plan</a>
</div></div>
<?php endif; ?>

<div class="row g-3 mb-3">
  <div class="col-lg-6"><div class="card h-100"><div class="card-body">
    <h2 class="section-title">ACME client plugin</h2>
    <?php if ($state['family'] !== 'opnsense'): ?>
      <p class="mb-0" role="status"><span class="status-badge tone-neutral">Not supported</span> <?= $h($state['error']) ?></p>
    <?php elseif ($state['plugin']['ready']): ?>
      <p class="mb-1" role="status"><span class="status-badge tone-success">Installed</span> os-acme-client<?= $state['plugin']['version'] !== '' ? ' (configuration ' . $h($state['plugin']['version']) . ')' : '' ?></p>
      <p class="small text-muted mb-0">Read from the configuration backup of <?= $h($state['backup_time'] ?? 'unknown') ?>.</p>
    <?php else: ?>
      <p class="mb-1" role="status"><span class="status-badge tone-warning">Not available</span> <?= $h($state['error']) ?></p>
      <?php if ($state['backup_time']): ?><p class="small text-muted mb-0">Read from the configuration backup of <?= $h($state['backup_time']) ?>.</p><?php endif; ?>
    <?php endif; ?>
  </div></div></div>
  <div class="col-lg-6"><div class="card h-100"><div class="card-body">
    <h2 class="section-title">Configuration from OPNManager</h2>
    <?php if ($c): ?>
      <dl class="row small mb-0">
        <dt class="col-sm-4">Names</dt><dd class="col-sm-8 font-monospace"><?= $h(implode(', ', (array)$c['domains'])) ?></dd>
        <dt class="col-sm-4">Certificate authority</dt><dd class="col-sm-8">Let's Encrypt<?= ($c['environment'] ?? '') === 'staging' ? ' (staging, not trusted)' : '' ?></dd>
        <dt class="col-sm-4">Validation</dt><dd class="col-sm-8"><?= ($c['validation'] ?? '') === 'dns01' ? 'DNS-01, ' . $h($providers[$c['dns_provider']]['label'] ?? $c['dns_provider']) . ' (credentials stored encrypted)' : 'HTTP-01' ?></dd>
        <dt class="col-sm-4">Renewal</dt><dd class="col-sm-8">after <?= (int)$c['renew_days'] ?> days<?= !empty($c['restart_gui']) ? ', then restart the web GUI' : '' ?></dd>
        <?php if ($cur['deployment']): ?>
        <dt class="col-sm-4">Latest deployment</dt><dd class="col-sm-8"><a href="/policy_deploy.php?id=<?= (int)$cur['deployment']['id'] ?>">#<?= (int)$cur['deployment']['id'] ?></a>
          <?= $h($cur['deployment']['target_status'] ?? $cur['deployment']['status']) ?></dd>
        <?php endif; ?>
      </dl>
    <?php else: ?>
      <p class="text-muted mb-0">None<?= $cur['component'] ? ' (removed)' : '' ?>. Certificates made by hand in the plugin are not changed by OPNManager.</p>
    <?php endif; ?>
  </div></div></div>
</div>

<div class="card mb-3"><div class="card-body">
  <h2 class="section-title">Certificates the firewall reports</h2>
  <?php if (!$reported): ?>
    <p class="text-muted mb-0">The agent has not reported certificates for this firewall.</p>
  <?php else: ?>
  <div class="table-responsive" role="region" aria-label="Certificates the firewall reports" tabindex="0">
    <table class="table table-sm mb-0"><thead><tr><th scope="col">Certificate</th><th scope="col">Issuer</th><th scope="col">Expires</th><th scope="col">Status</th></tr></thead><tbody>
    <?php foreach ($reported as $rc): $days = $rc['days_remaining'] === null ? null : (int)$rc['days_remaining']; ?>
      <tr><td class="small"><?= $h($rc['name'] ?: $rc['refid']) ?><?= $rc['acme_match'] ? ' <span class="status-badge tone-info">matches the configured names</span>' : '' ?></td>
        <td class="small text-muted"><?= $h(mb_substr((string)$rc['issuer'], 0, 60) ?: '-') ?></td>
        <td class="small text-muted"><?= $h($rc['not_after'] ?: '-') ?></td>
        <td class="small"><?php if ($days === null): ?>unknown<?php elseif ($days < 0): ?><span class="status-badge tone-danger">expired <?= abs($days) ?> days ago</span><?php else: ?><?= $days ?> days left<?php endif; ?>
          <?= $rc['in_use_flag'] ? '' : ' <span class="status-badge tone-neutral">not in use</span>' ?></td></tr>
    <?php endforeach; ?>
    </tbody></table>
  </div>
  <p class="small text-muted mt-2 mb-0">Metadata from the agent's certificate telemetry; private keys are never collected. A newly issued certificate appears here after the next check-in.</p>
  <?php endif; ?>
</div></div>

<?php if ($state['ok'] && !$depId): ?>
<form method="post" action="/firewall_acme.php" class="card card-body vstack gap-3 content-narrow mb-3" aria-label="ACME certificate configuration" autocomplete="off">
  <input type="hidden" name="csrf" value="<?= $h(csrf_token()) ?>"><input type="hidden" name="firewall_id" value="<?= $fid ?>">
  <h2 class="section-title mb-0"><?= $c ? 'Change the configuration' : 'Set up a certificate' ?></h2>
  <div><label class="form-label" for="acme-domains">Domain names</label>
    <textarea class="form-control font-monospace" id="acme-domains" name="domains" rows="3" required><?= $h(implode("\n", (array)$v['domains'])) ?></textarea>
    <div class="form-text">One per line; the first is the certificate's name. Internationalized names are converted to their ASCII form. A wildcard (*.example.com) needs DNS-01.</div></div>
  <div><label class="form-label" for="acme-email">Account e-mail address</label>
    <input class="form-control" type="email" id="acme-email" name="email" value="<?= $h($v['email']) ?>" maxlength="254" required></div>
  <div><label class="form-label" for="acme-env">Certificate authority</label>
    <select class="form-select" id="acme-env" name="environment">
      <option value="staging" <?= $v['environment'] === 'staging' ? 'selected' : '' ?>>Let's Encrypt staging (test certificates, not trusted)</option>
      <option value="production" <?= $v['environment'] === 'production' ? 'selected' : '' ?>>Let's Encrypt production</option>
    </select></div>
  <div><label class="form-label" for="acme-val">Validation</label>
    <select class="form-select" id="acme-val" name="validation">
      <option value="http01" <?= $v['validation'] === 'http01' ? 'selected' : '' ?>>HTTP-01: the firewall answers on port 80</option>
      <option value="dns01" <?= $v['validation'] === 'dns01' ? 'selected' : '' ?>>DNS-01: a TXT record through the DNS provider's API</option>
    </select></div>
  <fieldset class="border rounded p-3"><legend class="fs-6 w-auto px-1">DNS-01 provider</legend>
    <div class="row g-3">
      <div class="col-md-8"><label class="form-label" for="acme-provider">Provider</label>
        <select class="form-select" id="acme-provider" name="dns_provider">
          <option value="">(not used with HTTP-01)</option>
          <?php foreach ($providers as $pid => $p): ?><option value="<?= $h($pid) ?>" <?= $v['dns_provider'] === $pid ? 'selected' : '' ?>><?= $h($p['label']) ?></option><?php endforeach; ?>
        </select></div>
      <div class="col-md-4"><label class="form-label" for="acme-sleep">Wait for DNS (seconds)</label>
        <input class="form-control" type="number" id="acme-sleep" name="dns_sleep" min="0" max="3600" value="<?= (int)$v['dns_sleep'] ?>"></div>
      <?php foreach ($providers as $pid => $p): foreach ($p['fields'] as $id => [, $label, $req]): ?>
      <div class="col-md-6"><label class="form-label" for="acme-cred-<?= $h($pid . '-' . $id) ?>"><?= $h($p['label'] . ': ' . $label) ?><?= $req ? '' : ' (optional)' ?></label>
        <input class="form-control" type="password" id="acme-cred-<?= $h($pid . '-' . $id) ?>" name="cred[<?= $h($id) ?>]" value="" autocomplete="new-password" maxlength="512"
          data-acme-provider="<?= $h($pid) ?>"></div>
      <?php endforeach; endforeach; ?>
      <div class="col-12 form-text mt-1">Only the selected provider's fields are used. Credentials are stored encrypted, written only into the firewall's
        configuration and never shown again<?= $hasStoredCreds ? '; leave them empty to keep the stored ones' : '' ?>.</div>
    </div></fieldset>
  <div class="row g-3">
    <div class="col-md-6"><label class="form-label" for="acme-key">Key type</label>
      <select class="form-select" id="acme-key" name="key_type">
        <?php foreach ($keyTypes as $kid => [, $label]): ?><option value="<?= $h($kid) ?>" <?= $v['key_type'] === $kid ? 'selected' : '' ?>><?= $h($label) ?></option><?php endforeach; ?>
      </select></div>
    <div class="col-md-6"><label class="form-label" for="acme-renew">Renew after (days)</label>
      <input class="form-control" type="number" id="acme-renew" name="renew_days" min="1" max="80" value="<?= (int)$v['renew_days'] ?>"></div>
  </div>
  <div class="form-check form-switch"><input class="form-check-input" type="checkbox" role="switch" id="acme-gui" name="restart_gui" value="1" <?= $v['restart_gui'] ? 'checked' : '' ?>>
    <label class="form-check-label" for="acme-gui">Restart the web GUI after the certificate is issued or renewed</label></div>
  <p class="small text-muted mb-0">The web GUI keeps its current certificate until you select the issued one on the firewall (System &gt; Settings &gt; Administration).
    OPNManager never changes that choice, the agent's connection or any tunnel.</p>
  <div class="d-flex flex-wrap gap-2">
    <button class="btn btn-outline-primary" type="submit" name="action" value="preview"><i class="fas fa-eye" aria-hidden="true"></i>Preview</button>
    <button class="btn btn-primary" type="submit" name="action" value="save"><i class="fas fa-list-check" aria-hidden="true"></i>Save and plan</button>
  </div>
</form>
<?php if ($c): ?>
<form method="post" action="/firewall_acme.php" class="card card-body content-narrow" aria-label="Remove the ACME configuration">
  <input type="hidden" name="csrf" value="<?= $h(csrf_token()) ?>"><input type="hidden" name="firewall_id" value="<?= $fid ?>">
  <p class="small mb-2">Removing deletes OPNManager's account, validation, action, certificate entry and renewal job from the plugin. Certificates already issued
    stay on the firewall until they expire.</p>
  <div><button class="btn btn-outline-danger" type="submit" name="action" value="remove"><i class="fas fa-trash" aria-hidden="true"></i>Plan removal</button></div>
</form>
<?php endif; ?>
<script nonce="<?= htmlspecialchars(csp_nonce()) ?>">
(function () {
  const sel = document.getElementById('acme-provider');
  const sync = () => document.querySelectorAll('[data-acme-provider]').forEach(el => { el.disabled = el.dataset.acmeProvider !== sel.value; });
  if (sel) { sel.addEventListener('change', sync); sync(); }
})();
</script>
<?php endif; ?>
<?php include __DIR__ . '/inc/footer.php'; ?>
