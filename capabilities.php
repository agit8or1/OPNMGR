<?php
/**
 * Capability matrix (providers.capability_matrix).
 *
 *   GET ?target=&family=&level=&evidence=&q=   the matrix, filtered
 *
 * Every action graded per target from the repository's record of evidence (inc/providers/capabilities.php, the same
 * data as docs/CAPABILITY_MATRIX.md and GET /api/v1/capabilities), plus the lab validations recorded on this
 * installation (platform_validations), which are what the run-time gate reads. Read-only: nothing here changes a
 * firewall or a setting. Each firewall's own state is on its Capabilities page (firewall_capabilities.php).
 */
require_once __DIR__ . '/inc/bootstrap.php';
require_once __DIR__ . '/inc/providers/capabilities.php';
require_permission('platform.view');

$h = fn($v) => htmlspecialchars((string)$v, ENT_QUOTES, 'UTF-8');
$targets = provider_capability_targets();
$levels = provider_capability_level_names();
$evidenceNames = ['none' => 'None', 'fixture_tested' => 'Fixture tested', 'lab_verified' => 'Lab verified', 'production_validated' => 'Production validated'];
$implNames = ['implemented' => 'Implemented', 'unsupported' => 'Unsupported', 'unknown' => 'Unknown', 'license_limited' => 'Licence limited'];
$policyNames = ['read' => 'Read only', 'validated' => 'Write (validated)', 'lab_devices_only' => 'Write: lab devices only', 'refused' => 'Refused'];

$pick = function (string $k, array $allowed): string {
    $v = is_string($_GET[$k] ?? null) ? $_GET[$k] : '';
    return in_array($v, $allowed, true) ? $v : '';
};
$f = [
    'target'   => $pick('target', array_keys($targets)),
    'family'   => $pick('family', ['opnsense', 'pfsense']),
    'level'    => $pick('level', array_map('strval', array_keys($levels))),
    'evidence' => $pick('evidence', array_keys($evidenceNames)),
    'q'        => is_string($_GET['q'] ?? null) ? substr(trim($_GET['q']), 0, 100) : '',
];
$all = provider_capability_matrix();
$rows = provider_capability_filter($all, $f);

$recorded = [];
try {
    $recorded = db()->query('SELECT platform_family, platform_edition, version_prefix, capability, agent_version, validated_at, evidence
                               FROM platform_validations ORDER BY platform_family, platform_edition, capability')->fetchAll(PDO::FETCH_ASSOC);
} catch (Throwable $e) {
    $recorded = [];
}

$tone = fn(string $ev): string => match ($ev) {
    'production_validated' => 'tone-success', 'lab_verified' => 'tone-info', 'fixture_tested' => 'tone-warning', default => 'tone-neutral',
};

header('Cache-Control: no-store, max-age=0');
$page_title = 'Capability matrix';
include __DIR__ . '/inc/header.php';
?>
<div class="page-header">
  <h1>Capability matrix</h1>
  <p class="page-description">What OPNManager does on each platform, action by action, and the evidence behind each grade. Contract <?= $h(PROVIDER_CONTRACT_VERSION) ?>.</p>
</div>

<div class="alert alert-info" role="note">
  Implementation and evidence are graded separately: implemented code with no lab or production evidence is not validated.
  Levels group actions for reading only and never grant anything. Writes without lab or production evidence run only on
  designated lab firewalls; at run time the provider registry and each firewall's platform checks decide, using the
  validations recorded on this installation (listed at the end). pfSense Plus has never been seen by this project.
</div>

<form method="get" action="/capabilities.php" class="card card-body mb-3" role="search" aria-label="Filter the capability matrix">
  <div class="row g-2 align-items-end">
    <div class="col-sm-6 col-lg-2">
      <label class="form-label" for="cm-target">Target</label>
      <select class="form-select" id="cm-target" name="target">
        <option value="">All targets</option>
        <?php foreach ($targets as $id => $t): ?><option value="<?= $h($id) ?>"<?= $f['target'] === $id ? ' selected' : '' ?>><?= $h($t['label']) ?></option><?php endforeach; ?>
      </select>
    </div>
    <div class="col-sm-6 col-lg-2">
      <label class="form-label" for="cm-family">Family</label>
      <select class="form-select" id="cm-family" name="family">
        <option value="">All families</option>
        <option value="opnsense"<?= $f['family'] === 'opnsense' ? ' selected' : '' ?>>OPNsense</option>
        <option value="pfsense"<?= $f['family'] === 'pfsense' ? ' selected' : '' ?>>pfSense</option>
      </select>
    </div>
    <div class="col-sm-6 col-lg-2">
      <label class="form-label" for="cm-level">Level</label>
      <select class="form-select" id="cm-level" name="level">
        <option value="">All levels</option>
        <?php foreach ($levels as $n => $name): ?><option value="<?= (int)$n ?>"<?= $f['level'] === (string)$n ? ' selected' : '' ?>><?= (int)$n ?> <?= $h($name) ?></option><?php endforeach; ?>
      </select>
    </div>
    <div class="col-sm-6 col-lg-2">
      <label class="form-label" for="cm-evidence">Evidence</label>
      <select class="form-select" id="cm-evidence" name="evidence">
        <option value="">Any evidence</option>
        <?php foreach ($evidenceNames as $k => $name): ?><option value="<?= $h($k) ?>"<?= $f['evidence'] === $k ? ' selected' : '' ?>><?= $h($name) ?></option><?php endforeach; ?>
      </select>
    </div>
    <div class="col-sm-8 col-lg-2">
      <label class="form-label" for="cm-q">Search</label>
      <input class="form-control" id="cm-q" name="q" value="<?= $h($f['q']) ?>" placeholder="action or source">
    </div>
    <div class="col-sm-4 col-lg-2 d-flex gap-2">
      <button class="btn btn-primary" type="submit"><i class="fas fa-filter" aria-hidden="true"></i>Filter</button>
      <?php if (array_filter($f)): ?><a class="btn btn-outline-secondary" href="/capabilities.php">Clear</a><?php endif; ?>
    </div>
  </div>
  <p class="small text-muted mt-2 mb-0" role="status"><?= count($rows) ?> of <?= count($all) ?> graded actions shown.</p>
</form>

<div class="card mb-3">
  <div class="table-responsive">
  <table class="table table-sm mb-0">
    <caption class="visually-hidden">Capability matrix: one row per action and target</caption>
    <thead><tr>
      <th scope="col">Target</th><th scope="col">Level</th><th scope="col">Action</th><th scope="col">Permission</th>
      <th scope="col">Implementation</th><th scope="col">Evidence</th><th scope="col">Date</th><th scope="col">Writes</th><th scope="col">Source or reason</th>
    </tr></thead>
    <tbody>
    <?php foreach ($rows as $r): ?>
      <tr>
        <td><?= $h($r['target_label']) ?></td>
        <td><?= (int)$r['level'] ?> <?= $h($levels[$r['level']]) ?></td>
        <th scope="row" class="fw-normal"><code><?= $h($r['action']) ?></code><br><span class="small"><?= $h($r['label']) ?></span></th>
        <td><code><?= $h($r['required_permission']) ?></code></td>
        <td><?= $h($implNames[$r['implementation']] ?? $r['implementation']) ?></td>
        <td><span class="status-badge <?= $tone($r['evidence']) ?>"><?= $h($evidenceNames[$r['evidence']] ?? $r['evidence']) ?></span>
          <?php if ($r['evidence'] !== 'none' && $r['evidence_basis'] === 'capability'): ?><span class="small text-muted d-block">for the <?= $h($r['capability']) ?> capability</span><?php endif; ?></td>
        <td><?= $h($r['evidence_date'] ?? '') ?></td>
        <td><?= $h($policyNames[$r['write_policy']] ?? $r['write_policy']) ?></td>
        <td class="small"><?php if ($r['evidence_environment'] !== '' && $r['evidence'] !== 'none'): ?><?= $h($r['evidence_environment']) ?>. <?php endif; ?><?= $h($r['evidence_source'] !== '' ? $r['evidence_source'] : $r['unavailable_reason']) ?>
          <?php if ($r['implementation'] !== 'implemented' && $r['unavailable_reason'] !== '' && $r['evidence_source'] !== ''): ?><span class="d-block text-muted"><?= $h($r['unavailable_reason']) ?></span><?php endif; ?></td>
      </tr>
    <?php endforeach; ?>
    <?php if (!$rows): ?><tr><td colspan="9" class="text-muted">No graded action matches.</td></tr><?php endif; ?>
    </tbody>
  </table>
  </div>
</div>

<h2 class="section-title">Validations recorded on this installation</h2>
<p class="small text-muted">What the run-time gate reads: a write on pfSense (or a capability outside the OPNsense baseline) is allowed off the lab list only for a platform, edition and version prefix recorded here, from a firewall's Capabilities page.</p>
<div class="card mb-3">
  <div class="table-responsive">
  <table class="table table-sm mb-0">
    <caption class="visually-hidden">Lab validations recorded on this installation</caption>
    <thead><tr><th scope="col">Platform</th><th scope="col">Edition</th><th scope="col">Version prefix</th><th scope="col">Capability</th><th scope="col">Agent</th><th scope="col">Validated</th><th scope="col">Evidence</th></tr></thead>
    <tbody>
    <?php foreach ($recorded as $v): ?>
      <tr><td><?= $h($v['platform_family']) ?></td><td><?= $h($v['platform_edition']) ?></td><td><?= $h($v['version_prefix']) ?></td>
        <td><code><?= $h($v['capability']) ?></code></td><td><?= $h($v['agent_version']) ?></td><td><?= $h($v['validated_at']) ?></td><td class="small"><?= $h($v['evidence']) ?></td></tr>
    <?php endforeach; ?>
    <?php if (!$recorded): ?><tr><td colspan="7" class="text-muted">None recorded on this installation.</td></tr><?php endif; ?>
    </tbody>
  </table>
  </div>
</div>
<?php include __DIR__ . '/inc/footer.php'; ?>
