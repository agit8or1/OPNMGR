<?php
/**
 * One security profile (3.97.0): edit the draft (mode, options and "mandatory" per protection, each with its
 * explanation, impact, dependencies and compatibility), publish, history, export, clone, assignments, customer and
 * firewall values, overrides, and compliance of the firewalls it applies to.
 */
require_once __DIR__ . '/inc/bootstrap.php';
require_once __DIR__ . '/inc/security/profiles.php';
require_permission('security.view');

$h = fn($v) => htmlspecialchars((string)$v, ENT_QUOTES, 'UTF-8');
$id = (int)($_GET['id'] ?? 0);
$prof = security_profile_get($id);
if (!$prof) {
    header('Location: /security_profiles.php');
    exit;
}
if (isset($_GET['export'])) {
    $ex = security_profile_export($id);
    header('Content-Type: application/json');
    header('Content-Disposition: attachment; filename="' . preg_replace('/[^A-Za-z0-9._-]+/', '-', $prof['name']) . '.security-profile.json"');
    echo json_encode($ex, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES);
    exit;
}
$can = can('security.profiles');
$tid = (int)$prof['template_id'];
$notice = null;
$noticeType = 'info';
$say = function (bool $ok, string $good, $errors) use (&$notice, &$noticeType) {
    [$notice, $noticeType] = $ok ? [$good, 'success'] : [implode(' ', (array)$errors), 'danger'];
};

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    if (!csrf_verify($_POST['csrf'] ?? '')) {
        $say(false, '', 'Invalid CSRF token.');
    } elseif (!$can) {
        $say(false, '', 'Your role does not permit changing security profiles.');
    } else {
        switch ((string)($_POST['action'] ?? '')) {
            case 'save_draft':
                $r = security_profile_save_draft($id, (array)($_POST['p'] ?? []), (string)($_POST['notes'] ?? ''));
                $say($r['ok'], security_profile_published($id)
                    ? 'Draft saved. It is not in use yet: the profiles list, deployments and assigned firewalls keep the published revision until you publish the draft (below).'
                    : 'Draft saved. Publish it (below) to make the profile deployable.', $r['error']);
                break;
            case 'publish':
                if (!can('template.publish')) { $say(false, '', 'Publishing needs the template.publish permission.'); break; }
                $r = security_profile_publish($id);
                $say($r['ok'], 'Published. Firewalls it is assigned to show as pending until the change is deployed.', $r['errors']);
                break;
            case 'assign':
                $st = (string)($_POST['scope_type'] ?? '');
                $sid = (int)($_POST['scope_id_' . $st] ?? 0);
                $ok = match ($st) { 'customer' => scope_can_customer($sid), 'firewall' => scope_can_firewall($sid), default => false };
                $r = $ok ? security_profile_assign($id, $st, $sid) : ['ok' => false, 'error' => 'Choose a customer or firewall in your scope'];
                $say($r['ok'], 'Assigned. Deploy it to apply.', $r['error']);
                break;
            case 'unassign':
                $aid = (int)($_POST['assignment_id'] ?? 0);
                $q = db()->prepare('SELECT * FROM policy_assignments WHERE id = ? AND template_id = ?');
                $q->execute([$aid, $tid]);
                $a = $q->fetch(PDO::FETCH_ASSOC);
                $ok = $a && ($a['scope_type'] === 'customer' ? scope_can_customer((int)$a['scope_id']) : scope_can_firewall((int)$a['scope_id']));
                $r = $ok ? policy_assignment_remove($aid) : ['ok' => false, 'error' => 'Assignment not found'];
                $say($r['ok'], 'Assignment removed. The protections stay on the firewalls until another plan removes them.', $r['error'] ?? '');
                break;
            case 'set_value':
                $st = (string)($_POST['scope_type'] ?? '');
                $sid = (int)($_POST['scope_id_' . $st] ?? 0);
                $name = (string)($_POST['name'] ?? '');
                $types = ['management_sources' => 'list:network', 'authorized_smtp_servers' => 'list:network', 'wan_interface' => 'interface', 'lan_interface' => 'interface'];
                $ok = isset($types[$name]) && match ($st) { 'customer' => scope_can_customer($sid), 'firewall' => scope_can_firewall($sid), default => false };
                $r = $ok ? policy_variable_set($st, $sid, $tid, $name, $types[$name], (string)($_POST['value'] ?? '')) : ['ok' => false, 'error' => 'Choose a value and a customer or firewall in your scope'];
                $say($r['ok'], "{$name} saved.", $r['error']);
                break;
            case 'override':
                $fid = (int)($_POST['firewall_id'] ?? 0);
                $r = scope_can_firewall($fid)
                    ? security_profile_override($id, $fid, (string)($_POST['protection'] ?? ''), (string)($_POST['reason'] ?? ''), (string)($_POST['owner'] ?? ''),
                                                trim((string)($_POST['expires_at'] ?? '')) ?: null)
                    : ['ok' => false, 'error' => 'Firewall not found'];
                $say($r['ok'], 'Override recorded. That firewall\'s next plan leaves the protection out.', $r['error']);
                break;
            case 'revoke_override':
                $eid = (int)($_POST['exception_id'] ?? 0);
                $q = db()->prepare('SELECT firewall_id FROM policy_exceptions WHERE id = ? AND template_id = ?');
                $q->execute([$eid, $tid]);
                $f = $q->fetchColumn();
                $r = $f !== false && scope_can_firewall((int)$f) ? policy_exception_revoke($eid) : ['ok' => false, 'error' => 'Override not found'];
                $say($r['ok'], 'Override removed.', $r['error'] ?? '');
                break;
        }
    }
}

$catalog = security_protection_catalog();
$draft = security_profile_draft($id);
$pub = security_profile_published($id);
$edit = $draft['settings_decoded'] ?? $pub['settings_decoded'] ?? security_profile_normalize([]);
$pending = security_profile_pending_changes($id);
$revs = security_profile_revisions($id);
$assign = db()->prepare("SELECT a.*, CASE a.scope_type WHEN 'customer' THEN (SELECT name FROM customers WHERE id = a.scope_id)
                                 WHEN 'firewall' THEN (SELECT hostname FROM firewalls WHERE id = a.scope_id)
                                 WHEN 'site' THEN (SELECT name FROM sites WHERE id = a.scope_id) END AS scope_name
                           FROM policy_assignments a WHERE a.template_id = ? AND a.is_active = 1 ORDER BY a.scope_type, a.id");
$assign->execute([$tid]);
$assignments = array_values(array_filter($assign->fetchAll(PDO::FETCH_ASSOC), fn($a) => $a['scope_type'] === 'customer' ? scope_can_customer((int)$a['scope_id'])
    : ($a['scope_type'] === 'firewall' ? scope_can_firewall((int)$a['scope_id']) : can('settings.manage'))));
$values = db()->prepare("SELECT v.*, CASE v.scope_type WHEN 'customer' THEN (SELECT name FROM customers WHERE id = v.scope_id)
                                WHEN 'firewall' THEN (SELECT hostname FROM firewalls WHERE id = v.scope_id) ELSE 'Default' END AS scope_name
                          FROM policy_variable_values v WHERE v.template_id = ? ORDER BY v.name, v.scope_type");
$values->execute([$tid]);
$values = array_values(array_filter($values->fetchAll(PDO::FETCH_ASSOC), fn($v) => $v['scope_type'] === 'global'
    || ($v['scope_type'] === 'customer' ? scope_can_customer((int)$v['scope_id']) : scope_can_firewall((int)$v['scope_id']))));
$overrides = security_profile_overrides($id);
[$sw, $sp] = scope_sql('c.id');
$cq = db()->prepare("SELECT id, name FROM customers c WHERE {$sw} ORDER BY name");
$cq->execute($sp);
$customers = $cq->fetchAll(PDO::FETCH_ASSOC);
[$fw_w, $fw_p] = scope_sql('f.customer_id');
$fq = db()->prepare("SELECT f.id, f.hostname, c.name AS customer_name FROM firewalls f LEFT JOIN customers c ON c.id = f.customer_id WHERE {$fw_w} ORDER BY c.name, f.hostname");
$fq->execute($fw_p);
$firewalls = $fq->fetchAll(PDO::FETCH_ASSOC);
$state = db()->prepare('SELECT s.firewall_id, s.compliance, s.last_evaluated_at, f.hostname FROM policy_firewall_state s JOIN firewalls f ON f.id = s.firewall_id WHERE s.template_id = ? ORDER BY f.hostname');
$state->execute([$tid]);
$compliance = array_values(array_filter($state->fetchAll(PDO::FETCH_ASSOC), fn($r) => scope_can_firewall((int)$r['firewall_id'])));
$tone = ['compliant' => 'success', 'pending' => 'warning', 'drifted' => 'danger', 'exception' => 'info', 'invalid' => 'danger', 'conflict' => 'danger', 'unknown' => 'neutral'];
$csrf = csrf_token();
$hidden = '<input type="hidden" name="csrf" value="' . $h($csrf) . '">';
$scopePicker = function (string $prefix) use ($customers, $firewalls, $h) {
    $o = '<div class="row g-2"><div class="col-md-4"><label class="form-label" for="' . $prefix . '-st">For</label><select class="form-select" id="' . $prefix . '-st" name="scope_type">'
       . '<option value="customer">Customer</option><option value="firewall">Firewall</option></select></div>'
       . '<div class="col-md-8"><label class="form-label" for="' . $prefix . '-c">Customer</label><select class="form-select" id="' . $prefix . '-c" name="scope_id_customer"><option value="0">-</option>';
    foreach ($customers as $c) { $o .= '<option value="' . (int)$c['id'] . '">' . $h($c['name']) . '</option>'; }
    $o .= '</select><label class="form-label mt-2" for="' . $prefix . '-f">or firewall</label><select class="form-select" id="' . $prefix . '-f" name="scope_id_firewall"><option value="0">-</option>';
    foreach ($firewalls as $f) { $o .= '<option value="' . (int)$f['id'] . '">' . $h(($f['customer_name'] ? $f['customer_name'] . ' / ' : '') . $f['hostname']) . '</option>'; }
    return $o . '</select></div></div>';
};
$page_title = $prof['name'] . ' · Security profile';
include __DIR__ . '/inc/header.php';
?>
<div class="page-header">
  <h1><?= $h($prof['name']) ?> <?= $prof['builtin'] === 'enhanced' ? '<span class="status-badge tone-info align-middle">Recommended</span>' : '' ?></h1>
  <div class="page-actions">
    <a class="btn btn-secondary" href="/security_profiles.php"><i class="fas fa-arrow-left" aria-hidden="true"></i>All profiles</a>
    <a class="btn btn-secondary" href="/security_profile.php?id=<?= $id ?>&amp;export=1"><i class="fas fa-download" aria-hidden="true"></i>Export</a>
  </div>
  <p class="page-description"><?= $h($prof['description'] ?? '') ?>
    <?= $pub ? 'Published revision ' . (int)$pub['revision'] . '.' : 'Not published yet.' ?> <?= $draft ? 'A draft is open.' : '' ?></p>
</div>
<?php require __DIR__ . '/inc/security_subnav.php'; ?>
<?php if ($notice !== null): ?><div class="alert alert-<?= $h($noticeType) ?>" role="alert"><?= $h($notice) ?></div><?php endif; ?>
<?php if ($pending !== null): ?>
<div class="alert alert-warning" role="status" id="unpublished">
  <strong>Draft revision <?= (int)$pending['draft_revision'] ?> has changes that are not published:</strong>
  <?= $h(implode(', ', array_map(fn($k) => ($catalog[$k]['label'] ?? $k) . ' (' . security_profile_mode_label($pending['changed'][$k]['from']) . ' → ' . security_profile_mode_label($pending['changed'][$k]['to']) . ')', array_keys($pending['changed'])))) ?>.
  The profiles list, deployments and assigned firewalls use revision <?= (int)$pending['published_revision'] ?> until you
  <a href="#publish">publish the draft</a>.
</div>
<?php endif; ?>

<form method="post" class="card mb-3" aria-labelledby="prot-title">
  <div class="card-header d-flex align-items-center gap-2"><h2 class="section-title mb-0" id="prot-title">Protections</h2>
    <span class="small text-muted"><?= $draft ? 'Editing the draft' : 'Showing the published revision; saving creates a draft' ?></span></div>
  <?= $hidden ?><input type="hidden" name="action" value="save_draft">
  <div class="list-group list-group-flush">
  <?php foreach ($catalog as $key => $c): $s = $edit[$key] ?? ['mode' => 'off', 'mandatory' => false, 'options' => []]; ?>
    <div class="list-group-item py-3">
      <div class="row g-3">
        <div class="col-lg-7">
          <div class="fw-semibold"><?= $h($c['label']) ?> <span class="small text-muted fw-normal"><?= $h($c['category']) ?> · risk <?= $h($c['risk']) ?></span></div>
          <div class="small"><?= $h($c['explanation']) ?></div>
          <div class="small text-muted mt-1"><strong>Impact:</strong> <?= $h($c['impact']) ?></div>
          <div class="small text-muted"><strong>Needs:</strong> <?= $h($c['depends']) ?> <strong>Works on:</strong> <?= $h($c['compat']) ?></div>
        </div>
        <div class="col-lg-5">
          <fieldset <?= $can ? '' : 'disabled' ?>><legend class="visually-hidden"><?= $h($c['label']) ?></legend>
          <div class="d-flex flex-wrap gap-3">
            <?php foreach ($c['modes'] as $m): ?>
              <div class="form-check"><input class="form-check-input" type="radio" name="p[<?= $h($key) ?>][mode]" id="m-<?= $h($key . '-' . $m) ?>" value="<?= $h($m) ?>" <?= $s['mode'] === $m ? 'checked' : '' ?>>
                <label class="form-check-label" for="m-<?= $h($key . '-' . $m) ?>"><?= $h(['off' => 'Off', 'monitor' => 'Monitor', 'enforce' => 'On'][$m]) ?></label></div>
            <?php endforeach; ?>
          </div>
          <?php foreach ($c['options'] ?? [] as $o => $allowed): ?>
            <label class="form-label small mt-2" for="o-<?= $h($key . '-' . $o) ?>"><?= $h(ucfirst($o)) ?></label>
            <select class="form-select form-select-sm" id="o-<?= $h($key . '-' . $o) ?>" name="p[<?= $h($key) ?>][options][<?= $h($o) ?>]">
              <?php foreach ($allowed as $v): ?><option value="<?= $h($v) ?>" <?= ($s['options'][$o] ?? '') === $v ? 'selected' : '' ?>><?= $h($v === 'both' ? 'Inbound and outbound' : ucfirst($v)) ?></option><?php endforeach; ?>
            </select>
          <?php endforeach; ?>
          <div class="form-check mt-2"><input class="form-check-input" type="checkbox" name="p[<?= $h($key) ?>][mandatory]" value="1" id="mand-<?= $h($key) ?>" <?= !empty($s['mandatory']) ? 'checked' : '' ?>>
            <label class="form-check-label small" for="mand-<?= $h($key) ?>">Mandatory (only administrators can override it per firewall)</label></div>
          </fieldset>
        </div>
      </div>
    </div>
  <?php endforeach; ?>
  </div>
  <?php if ($can): ?>
  <div class="card-body d-flex flex-wrap gap-2 align-items-end">
    <div class="flex-grow-1"><label class="form-label" for="notes">Notes for this revision</label><input class="form-control" id="notes" name="notes" maxlength="500" value="<?= $h($draft['notes'] ?? '') ?>"></div>
    <button class="btn btn-secondary">Save draft</button>
  </div>
  <?php endif; ?>
</form>
<?php if ($can && $draft): ?>
<form method="post" class="mb-3" id="publish" data-confirm="Publish revision <?= (int)$draft['revision'] ?> of <?= $h($prof['name']) ?>? Firewalls it is assigned to become pending until it is deployed.">
  <?= $hidden ?><input type="hidden" name="action" value="publish"><button class="btn btn-primary"><i class="fas fa-upload" aria-hidden="true"></i>Publish the draft</button>
</form>
<?php endif; ?>

<div class="row g-3">
  <div class="col-xl-6">
    <section class="card mb-3" aria-labelledby="as-title"><div class="card-header"><h2 class="section-title mb-0" id="as-title">Assigned to</h2></div>
      <div class="card-body">
        <?php if (!$assignments): ?><p class="text-muted small">Not assigned. Use <a href="/security_profiles.php">Deploy a profile</a>, or assign here.</p><?php endif; ?>
        <ul class="list-unstyled mb-3">
        <?php foreach ($assignments as $a): ?>
          <li class="d-flex align-items-center gap-2 mb-1"><span class="status-badge tone-neutral"><?= $h($a['scope_type']) ?></span> <?= $h($a['scope_name'] ?? '#' . $a['scope_id']) ?>
            <?php if ($can): ?><form method="post" class="ms-auto" data-confirm="Remove this assignment?"><?= $hidden ?><input type="hidden" name="action" value="unassign">
              <input type="hidden" name="assignment_id" value="<?= (int)$a['id'] ?>"><button class="icon-button" aria-label="Remove assignment" title="Remove"><i class="fas fa-xmark" aria-hidden="true"></i></button></form><?php endif; ?></li>
        <?php endforeach; ?>
        </ul>
        <?php if ($can && $pub): ?>
        <form method="post" class="vstack gap-2"><?= $hidden ?><input type="hidden" name="action" value="assign"><?= $scopePicker('as') ?>
          <div><button class="btn btn-secondary btn-sm">Assign</button></div></form>
        <?php endif; ?>
      </div></section>

    <section class="card mb-3" aria-labelledby="val-title"><div class="card-header"><h2 class="section-title mb-0" id="val-title">Values per customer or firewall</h2></div>
      <div class="card-body">
        <p class="small text-muted">management_sources: who may manage firewalls from the internet. authorized_smtp_servers: the mail servers LAN clients may use on port 25.
          wan_interface and lan_interface default to wan and lan. A firewall value beats a customer value.</p>
        <table class="table table-sm"><thead><tr><th scope="col">Value</th><th scope="col">For</th><th scope="col">Setting</th></tr></thead><tbody>
          <?php foreach ($values as $v): ?><tr><td class="font-monospace small"><?= $h($v['name']) ?></td><td class="small"><?= $h($v['scope_name'] ?? '') ?></td>
            <td class="small font-monospace"><?= $h(implode(', ', (array)json_decode((string)$v['value'], true))) ?></td></tr><?php endforeach; ?>
        </tbody></table>
        <?php if ($can && $pub): ?>
        <form method="post" class="vstack gap-2"><?= $hidden ?><input type="hidden" name="action" value="set_value">
          <div class="row g-2"><div class="col-md-5"><label class="form-label" for="v-name">Value</label><select class="form-select" id="v-name" name="name">
            <option>management_sources</option><option>authorized_smtp_servers</option><option>wan_interface</option><option>lan_interface</option></select></div>
            <div class="col-md-7"><label class="form-label" for="v-value">Setting</label><input class="form-control" id="v-value" name="value" placeholder="e.g. 198.51.100.0/24, 203.0.113.7"></div></div>
          <?= $scopePicker('v') ?><div><button class="btn btn-secondary btn-sm">Save value</button></div></form>
        <?php endif; ?>
      </div></section>
  </div>
  <div class="col-xl-6">
    <section class="card mb-3" aria-labelledby="ov-title"><div class="card-header"><h2 class="section-title mb-0" id="ov-title">Overrides</h2></div>
      <div class="card-body">
        <?php if (!$overrides): ?><p class="small text-muted">No firewall has a protection turned off.</p><?php endif; ?>
        <ul class="list-unstyled">
        <?php foreach ($overrides as $fid => $list): foreach ($list as $prot => $e): ?>
          <li class="mb-2 small"><strong><?= $h($e['hostname']) ?></strong>: <?= $h($prot === '*' ? 'whole profile (another profile applies)' : ($catalog[$prot]['label'] ?? $prot)) ?>
            <div class="text-muted"><?= $h($e['reason']) ?> · owner <?= $h($e['owner']) ?><?= $e['expires_at'] ? ' · until ' . $h($e['expires_at']) : '' ?></div>
            <?php if ($can && $prot !== '*'): ?><form method="post" data-confirm="Remove this override? The protection returns on the next deployment."><?= $hidden ?>
              <input type="hidden" name="action" value="revoke_override"><input type="hidden" name="exception_id" value="<?= (int)$e['id'] ?>"><button class="btn btn-link btn-sm p-0">Remove</button></form><?php endif; ?></li>
        <?php endforeach; endforeach; ?>
        </ul>
        <?php if ($can && $pub): ?>
        <form method="post" class="vstack gap-2"><?= $hidden ?><input type="hidden" name="action" value="override">
          <div class="row g-2"><div class="col-md-6"><label class="form-label" for="ov-fw">Firewall</label><select class="form-select" id="ov-fw" name="firewall_id">
            <?php foreach ($firewalls as $f): ?><option value="<?= (int)$f['id'] ?>"><?= $h($f['hostname']) ?></option><?php endforeach; ?></select></div>
            <div class="col-md-6"><label class="form-label" for="ov-p">Protection</label><select class="form-select" id="ov-p" name="protection">
            <?php foreach ($catalog as $k => $c): if (($pub['settings_decoded'][$k]['mode'] ?? 'off') === 'off') { continue; } ?>
              <option value="<?= $h($k) ?>"><?= $h($c['label']) ?><?= !empty($pub['settings_decoded'][$k]['mandatory']) ? ' (mandatory)' : '' ?></option><?php endforeach; ?></select></div></div>
          <label class="form-label" for="ov-r">Reason</label><input class="form-control" id="ov-r" name="reason" required minlength="5">
          <div class="row g-2"><div class="col-md-6"><label class="form-label" for="ov-o">Owner</label><input class="form-control" id="ov-o" name="owner" required></div>
            <div class="col-md-6"><label class="form-label" for="ov-e">Until (optional)</label><input class="form-control" type="date" id="ov-e" name="expires_at"></div></div>
          <div><button class="btn btn-secondary btn-sm">Turn off for this firewall</button></div></form>
        <?php endif; ?>
      </div></section>

    <section class="card mb-3" aria-labelledby="co-title"><div class="card-header"><h2 class="section-title mb-0" id="co-title">Compliance</h2></div>
      <div class="card-body">
        <?php if (!$compliance): ?><p class="small text-muted mb-0">Not evaluated yet: compliance is computed by the policy compliance job for firewalls the profile is assigned to.</p><?php endif; ?>
        <ul class="list-unstyled mb-0"><?php foreach ($compliance as $c): ?><li class="small mb-1"><?= $h($c['hostname']) ?>
          <span class="status-badge tone-<?= $tone[$c['compliance']] ?? 'neutral' ?>"><?= $h($c['compliance']) ?></span> <span class="text-muted"><?= $h($c['last_evaluated_at']) ?></span></li><?php endforeach; ?></ul>
      </div></section>

    <section class="card mb-3" aria-labelledby="hi-title"><div class="card-header"><h2 class="section-title mb-0" id="hi-title">History</h2></div>
      <div class="card-body"><ul class="list-unstyled mb-0">
        <?php foreach ($revs as $r): ?><li class="small mb-1">Revision <?= (int)$r['revision'] ?> <span class="status-badge tone-<?= $r['status'] === 'published' ? 'success' : 'neutral' ?>"><?= $h($r['status']) ?></span>
          <span class="text-muted"><?= $h($r['published_at'] ?? $r['created_at']) ?> <?= $h($r['published_by'] ?? $r['created_by']) ?></span><?= $r['notes'] ? ' · ' . $h($r['notes']) : '' ?></li><?php endforeach; ?>
      </ul></div></section>
  </div>
</div>
<?php include __DIR__ . '/inc/footer.php'; ?>
