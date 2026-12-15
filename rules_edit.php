<?php
/**
 * Change one OPNsense filter rule (roadmap policy.rules_editor), opened from the rule viewer (rules.php).
 *
 *   GET   ?id=N&op=add[&group=K]                 a new rule
 *   GET   ?id=N&op=edit|toggle|delete|move&section=mvc|legacy&ref=R
 *   POST  action=preview                         validate and show the change, before and after; nothing is saved
 *   POST  action=plan                            plan it: a revision of the firewall's rule-editor template and a deployment
 *
 * Nothing reaches the firewall until the deployment is approved and applied on the policy deployment page, which only
 * applies on lab firewalls (policy_apply_lab_firewall_ids) with a pre-change backup and automatic rollback.
 * Requires template.manage (planning a deployment) and the firewall's customer scope; pfSense is not supported.
 */
require_once __DIR__ . '/inc/bootstrap.php';
require_once __DIR__ . '/inc/rules_editor.php';
require_permission('template.manage');

$h = fn($v) => htmlspecialchars((string)$v, ENT_QUOTES, 'UTF-8');
$src = $_SERVER['REQUEST_METHOD'] === 'POST' ? $_POST : $_GET;
$str = fn(string $k, int $max = 100) => is_string($src[$k] ?? null) ? substr($src[$k], 0, $max) : '';
$fid = (int)($src['id'] ?? 0);
require_firewall_scope($fid);
$fw = platform_firewall($fid);
if (!$fw) {
    http_response_code(404);
    exit('Firewall not found');
}
$op = $str('op', 8);
if (!in_array($op, policy_rule_edit_ops(), true)) {
    $op = 'edit';
}
$section = $str('section', 8);
$ref = $str('ref', 80);
$opLabels = ['add' => 'Add a rule', 'edit' => 'Edit rule', 'toggle' => 'Enable or disable rule', 'delete' => 'Delete rule', 'move' => 'Move rule'];

$errors = [];
$warnings = [];
$changes = [];
$depId = 0;
$rootErr = null;
$root = rules_editor_root($fw, $rootErr);
$sections = $root ? rules_editor_sections($root) : ['mvc' => false, 'legacy' => false];
if ($op === 'add' && !in_array($section, ['mvc', 'legacy'], true)) {
    $section = $sections['mvc'] ? 'mvc' : 'legacy';
}
$rule = ($root && $op !== 'add') ? rules_editor_rule($root, $section, $ref) : null;

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    $action = $str('action', 16);
    if (!csrf_verify($_POST['csrf'] ?? '')) {
        $errors = ['Invalid CSRF token. Reload the page and try again.'];
    } elseif (!in_array($action, ['preview', 'plan'], true)) {
        $errors = ['Unknown action'];
    } else {
        $req = ['op' => $op, 'section' => $section, 'ref' => $ref] + $_POST;
        if ($action === 'plan') {
            $r = rules_editor_plan($fw, $req);
            $errors = $r['errors'];
            $warnings = $r['warnings'];
            $changes = $r['changes'];
            $depId = (int)$r['deployment_id'];
        } else {
            $val = rules_editor_validate($fw, $req);
            $errors = $val['errors'];
            $warnings = $val['warnings'];
            $changes = $val['changes'];
        }
    }
}
if ($root === null) {
    $errors[] = (string)$rootErr;
} elseif ($op !== 'add' && $rule === null && !$depId) {
    $errors[] = 'This rule is not in the newest configuration backup of this firewall.';
} elseif ($rule !== null && $rule['values']['managed']) {
    $errors[] = 'This rule is managed by an OPNManager template; change the template instead.';
}
$canForm = $root !== null && !$depId && ($op === 'add' || ($rule !== null && !$rule['values']['managed']));

// The form's values: what was posted, else the rule as it is, else defaults for a new rule.
$cur = $rule['values'] ?? null;
$defaults = ['enabled' => true, 'action' => 'pass', 'interfaces' => [], 'floating' => false, 'quick' => true, 'direction' => 'in', 'ipprotocol' => 'inet',
             'protocol' => 'any', 'source' => ['net' => 'any', 'not' => false, 'port' => ''], 'destination' => ['net' => 'any', 'not' => false, 'port' => ''],
             'log' => false, 'description' => ''];
$v = $cur ?? $defaults;
if ($op === 'add' && !$v['interfaces']) {
    $g = $str('group', 40);
    $v['interfaces'] = $g !== '' && $g !== POLICY_RULE_EDIT_FLOATING ? [$g] : [];
}
if ($_SERVER['REQUEST_METHOD'] === 'POST' && in_array($op, ['add', 'edit'], true)) {
    $v = policy_rule_edit_values(rules_editor_input($_POST));
}
$ifaces = $root ? rules_editor_interfaces($root) : [];
$group = $cur['group'] ?? (count($v['interfaces']) === 1 ? $v['interfaces'][0] : POLICY_RULE_EDIT_FLOATING);
$anchors = $root && in_array($op, ['add', 'move'], true) && $sections[$section] ? rules_editor_anchors($root, $section, $group, $ref) : [];
$placement = $str('placement', 100) ?: ($op === 'add' ? 'bottom' : 'top');
$protocols = ['any' => 'any', 'tcp' => 'TCP', 'udp' => 'UDP', 'tcp/udp' => 'TCP/UDP', 'icmp' => 'ICMP', 'ipv6-icmp' => 'IPv6-ICMP', 'esp' => 'ESP', 'ah' => 'AH', 'gre' => 'GRE'];
$back = '/rules.php?id=' . $fid;

header('Cache-Control: no-store, max-age=0');
$page_title = $opLabels[$op];
include __DIR__ . '/inc/header.php';
?>
<div class="page-header">
  <h1><?= $h($opLabels[$op]) ?> <span class="text-muted fw-normal">· <?= $h($fw['hostname']) ?></span></h1>
  <div class="page-actions"><a class="btn btn-secondary" href="<?= $h($back) ?>"><i class="fas fa-arrow-left" aria-hidden="true"></i>Back to the rules</a></div>
  <p class="page-description">Changes are planned against the newest configuration backup and reach the firewall only after approval, through the policy deployment page.</p>
</div>
<?php if ($errors): ?>
  <div class="alert alert-<?= $depId ? 'warning' : 'danger' ?>" role="alert"><?= $depId ? 'Saved, but the deployment could not be planned cleanly:' : 'Nothing was changed:' ?>
    <ul class="mb-0"><?php foreach ($errors as $e): ?><li><?= $h($e) ?></li><?php endforeach; ?></ul></div>
<?php endif; ?>
<?php if ($warnings): ?>
  <div class="alert alert-warning" role="status"><ul class="mb-0"><?php foreach ($warnings as $w): ?><li><?= $h($w) ?></li><?php endforeach; ?></ul></div>
<?php endif; ?>
<?php if ($changes && !$errors): ?>
<div class="card mb-3"><div class="card-body">
  <h2 class="section-title"><?= $depId ? 'Planned change' : 'Preview: what would change' ?></h2>
  <div class="table-responsive" role="region" aria-label="Rule before and after" tabindex="0">
    <table class="table table-sm mb-0"><thead><tr><th scope="col">Rule</th><th scope="col">Field</th><th scope="col">Before</th><th scope="col">After</th></tr></thead><tbody>
    <?php foreach ($changes as $ch): foreach ($ch['fields'] as $f => [$from, $to]): ?>
      <tr><td class="small"><?= $h($ch['op']) ?> <span class="text-muted"><?= $h($ch['identity']) ?></span></td><td><code><?= $h($f) ?></code></td>
        <td class="small font-monospace text-danger"><?= $h($from ?? '-') ?></td><td class="small font-monospace text-success"><?= $h($to ?? '-') ?></td></tr>
    <?php endforeach; endforeach; ?>
    </tbody></table>
  </div>
</div></div>
<?php endif; ?>
<?php if ($depId): ?>
<div class="card"><div class="card-body">
  <h2 class="section-title">Next: approve and apply</h2>
  <p class="mb-2">The change is planned as deployment #<?= $depId ?>. Nothing reaches the firewall until it is approved (by a second person when two-person
    approval is on: rule changes are high impact) and applied, which happens only on firewalls allowed for live changes, with a fresh backup and automatic rollback.</p>
  <a class="btn btn-primary" href="/policy_deploy.php?id=<?= $depId ?>"><i class="fas fa-list-check" aria-hidden="true"></i>Review the plan</a>
</div></div>
<?php elseif ($canForm): ?>
<?php if ($rule !== null): ?>
<div class="card mb-3"><div class="card-body">
  <h2 class="section-title">The rule now</h2>
  <p class="small text-muted mb-2"><?= $h($section === 'mvc' ? 'Current (MVC) section' : 'Legacy section') ?>, <?= $h($rule['position']) ?>.
    <?= $rule['values']['gateway'] !== '' ? 'Gateway ' . $h($rule['values']['gateway']) . ' (kept). ' : '' ?>Other options of the rule are kept as they are.</p>
  <div class="table-responsive" role="region" aria-label="Current rule" tabindex="0">
    <table class="table table-sm mb-0"><tbody>
    <?php foreach ($rule['display'] as $f => $val): ?>
      <tr><th scope="row" class="small"><?= $h($f) ?></th><td class="small font-monospace"><?= $h($val) ?></td></tr>
    <?php endforeach; ?>
    </tbody></table>
  </div>
  <?php if ($op !== 'add'): ?>
  <nav class="d-flex gap-2 flex-wrap mt-3" aria-label="Other changes to this rule">
    <?php foreach (['edit' => 'Edit', 'toggle' => $rule['values']['enabled'] ? 'Disable' : 'Enable', 'move' => 'Move', 'delete' => 'Delete'] as $o => $lbl): if ($o === $op) { continue; } ?>
    <a class="btn btn-sm btn-outline-secondary" href="/rules_edit.php?<?= $h(http_build_query(['id' => $fid, 'op' => $o, 'section' => $section, 'ref' => $ref])) ?>"><?= $h($lbl) ?></a>
    <?php endforeach; ?>
  </nav>
  <?php endif; ?>
</div></div>
<?php endif; ?>
<form method="post" action="/rules_edit.php" class="card card-body vstack gap-3 content-narrow" aria-label="<?= $h($opLabels[$op]) ?>" autocomplete="off">
  <input type="hidden" name="csrf" value="<?= $h(csrf_token()) ?>"><input type="hidden" name="id" value="<?= $fid ?>">
  <input type="hidden" name="op" value="<?= $h($op) ?>"><input type="hidden" name="section" value="<?= $h($section) ?>">
  <input type="hidden" name="ref" value="<?= $h($ref) ?>"><input type="hidden" name="fingerprint" value="<?= $h($rule['fingerprint'] ?? '') ?>">
<?php if (in_array($op, ['add', 'edit'], true)): ?>
  <?php if ($op === 'add' && $sections['mvc'] && $sections['legacy']): ?>
  <p class="small text-muted mb-0">The rule is added to the current (MVC) section.</p>
  <?php endif; ?>
  <div class="row g-3">
    <div class="col-sm-4"><label class="form-label" for="re-action">Action</label>
      <select class="form-select" id="re-action" name="rule_action">
        <?php foreach (['pass' => 'Pass', 'block' => 'Block', 'reject' => 'Reject'] as $k => $lbl): ?><option value="<?= $k ?>"<?= $v['action'] === $k ? ' selected' : '' ?>><?= $lbl ?></option><?php endforeach; ?>
      </select></div>
    <div class="col-sm-8"><label class="form-label" for="re-ifs">Interfaces</label>
      <select class="form-select" id="re-ifs" name="interfaces[]" multiple size="<?= min(6, max(2, count($ifaces))) ?>" aria-describedby="re-ifs-help">
        <?php foreach ($ifaces as $k => $lbl): ?><option value="<?= $h($k) ?>"<?= in_array((string)$k, $v['interfaces'], true) ? ' selected' : '' ?>><?= $h($lbl) ?> (<?= $h($k) ?>)</option><?php endforeach; ?>
      </select>
      <div class="form-text" id="re-ifs-help">Two or more interfaces make a floating rule.</div></div>
  </div>
  <div class="d-flex gap-4 flex-wrap">
    <div class="form-check form-switch"><input class="form-check-input" type="checkbox" role="switch" id="re-enabled" name="enabled" value="1" <?= $v['enabled'] ? 'checked' : '' ?>>
      <label class="form-check-label" for="re-enabled">Enabled</label></div>
    <div class="form-check"><input class="form-check-input" type="checkbox" id="re-log" name="log" value="1" <?= $v['log'] ? 'checked' : '' ?>>
      <label class="form-check-label" for="re-log">Log matches</label></div>
    <?php if ($section === 'legacy'): ?>
    <div class="form-check"><input class="form-check-input" type="checkbox" id="re-floating" name="floating" value="1" <?= $v['floating'] ? 'checked' : '' ?>>
      <label class="form-check-label" for="re-floating">Floating</label></div>
    <?php endif; ?>
    <div class="form-check"><input class="form-check-input" type="checkbox" id="re-quick" name="quick" value="1" <?= $v['quick'] ? 'checked' : '' ?>>
      <label class="form-check-label" for="re-quick">Quick (floating rules: first match wins)</label></div>
  </div>
  <div class="row g-3">
    <div class="col-sm-4"><label class="form-label" for="re-dir">Direction</label>
      <select class="form-select" id="re-dir" name="direction">
        <?php foreach (['in' => 'in', 'out' => 'out', 'any' => 'any (floating only)'] as $k => $lbl): ?><option value="<?= $k ?>"<?= $v['direction'] === $k ? ' selected' : '' ?>><?= $lbl ?></option><?php endforeach; ?>
      </select></div>
    <div class="col-sm-4"><label class="form-label" for="re-ipp">IP version</label>
      <select class="form-select" id="re-ipp" name="ipprotocol">
        <?php foreach (['inet' => 'IPv4', 'inet6' => 'IPv6', 'inet46' => 'IPv4 and IPv6'] as $k => $lbl): ?><option value="<?= $k ?>"<?= $v['ipprotocol'] === $k ? ' selected' : '' ?>><?= $lbl ?></option><?php endforeach; ?>
      </select></div>
    <div class="col-sm-4"><label class="form-label" for="re-proto">Protocol</label>
      <select class="form-select" id="re-proto" name="protocol">
        <?php foreach ($protocols as $k => $lbl): ?><option value="<?= $h($k) ?>"<?= $v['protocol'] === $k ? ' selected' : '' ?>><?= $h($lbl) ?></option><?php endforeach; ?>
      </select></div>
  </div>
  <?php foreach (['source' => 'Source', 'destination' => 'Destination'] as $k => $lbl): ?>
  <fieldset class="border rounded p-3"><legend class="fs-6 w-auto px-1"><?= $lbl ?></legend>
    <div class="row g-3 align-items-end">
      <div class="col-md-6"><label class="form-label" for="re-<?= $k ?>">Address</label>
        <input class="form-control font-monospace" id="re-<?= $k ?>" name="<?= $k ?>" value="<?= $h($v[$k]['net']) ?>" maxlength="200" aria-describedby="re-addr-help"></div>
      <div class="col-md-3"><label class="form-label" for="re-<?= $k ?>-port">Port</label>
        <input class="form-control font-monospace" id="re-<?= $k ?>-port" name="<?= $k ?>_port" value="<?= $h($v[$k]['port']) ?>" maxlength="64"></div>
      <div class="col-md-3"><div class="form-check"><input class="form-check-input" type="checkbox" id="re-<?= $k ?>-not" name="<?= $k ?>_not" value="1" <?= $v[$k]['not'] ? 'checked' : '' ?>>
        <label class="form-check-label" for="re-<?= $k ?>-not">Not (invert)</label></div></div>
    </div></fieldset>
  <?php endforeach; ?>
  <div class="form-text" id="re-addr-help">Address: <code>any</code>, <code>(self)</code> for this firewall, an interface key for its network (<code>lan</code>) or
    address (<code>lanip</code>), an alias of this firewall, an IP address or a network such as <code>192.0.2.0/24</code>. Port: a port, a range like
    <code>8000-8080</code> or a port alias; ports need TCP, UDP or TCP/UDP.</div>
  <div><label class="form-label" for="re-desc">Description</label>
    <input class="form-control" id="re-desc" name="description" value="<?= $h($v['description']) ?>" maxlength="255"></div>
<?php elseif ($op === 'toggle'): ?>
  <input type="hidden" name="enabled" value="<?= $rule['values']['enabled'] ? '0' : '1' ?>">
  <p class="mb-0">This rule is <strong><?= $rule['values']['enabled'] ? 'enabled' : 'disabled' ?></strong>. The change <?= $rule['values']['enabled'] ? 'disables' : 'enables' ?> it.</p>
<?php elseif ($op === 'delete'): ?>
  <p class="mb-0">The change removes this rule from the firewall's configuration.</p>
<?php endif; ?>
<?php if (in_array($op, ['add', 'move'], true)): ?>
  <div><label class="form-label" for="re-place">Position</label>
    <select class="form-select" id="re-place" name="placement" aria-describedby="re-place-help">
      <option value="top"<?= $placement === 'top' ? ' selected' : '' ?>>At the top of its interface</option>
      <option value="bottom"<?= $placement === 'bottom' ? ' selected' : '' ?>>At the bottom of its interface</option>
      <?php foreach ($anchors as $aref => $albl): foreach (['before' => 'Before', 'after' => 'After'] as $w => $wl): $val = $w . ':' . $aref; ?>
      <option value="<?= $h($val) ?>"<?= $placement === $val ? ' selected' : '' ?>><?= $h($wl . ' ' . $albl) ?></option>
      <?php endforeach; endforeach; ?>
    </select>
    <div class="form-text" id="re-place-help">Rules are evaluated top to bottom within an interface; the first match wins.</div></div>
<?php endif; ?>
  <div class="form-text">A change that could block the manager's own access to the firewall is refused.</div>
  <div class="d-flex gap-2 align-items-center flex-wrap">
    <button class="btn btn-secondary" name="action" value="preview"><i class="fas fa-eye" aria-hidden="true"></i>Preview the change</button>
    <button class="btn btn-primary" name="action" value="plan"><i class="fas fa-pen" aria-hidden="true"></i>Plan the change</button>
    <a class="btn btn-secondary" href="<?= $h($back) ?>">Cancel</a></div>
</form>
<?php endif; ?>
<?php include __DIR__ . '/inc/footer.php'; ?>
