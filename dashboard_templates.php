<?php
/**
 * Shared dashboard templates (3.103.0, administrators: dashboard.templates).
 *
 * A template is a layout and its settings, nothing more: widget types, positions, sizes and options. It never carries
 * data or anyone's customer filters, and every widget is still checked against the viewer's permissions and customer
 * scope when it is shown, so a template cannot expose anything to someone who could not otherwise see it.
 * Templates are made from one of your own layouts, assigned to roles (the layout a user of that role starts with)
 * or marked as the default for everyone else, can lock widgets in place, and keep every version. Changing a template
 * never changes the copies users already made. Every change is audited.
 */
require_once __DIR__ . '/inc/bootstrap.php';
require_once __DIR__ . '/inc/dashboard/layouts.php';
require_permission('dashboard.templates');

$uid = dashboard_user_id();
$actor = (string)($_SESSION['username'] ?? 'unknown');
$flash = null;
$errors = [];
$h = fn($s) => htmlspecialchars((string)$s, ENT_QUOTES, 'UTF-8');

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    if (!csrf_verify($_POST['csrf'] ?? '')) {
        $errors[] = 'The form expired. Reload the page and try again.';
    } else {
        $act = (string)($_POST['action'] ?? '');
        $tid = (int)($_POST['template_id'] ?? 0);
        $meta = ['name' => $_POST['name'] ?? '', 'description' => $_POST['description'] ?? '', 'roles' => (array)($_POST['roles'] ?? []),
                 'new_user_default' => !empty($_POST['new_user_default']), 'locked' => (array)($_POST['locked'] ?? [])];
        $fromLayout = function (int $layoutId) use ($uid) {
            $v = dashboard_layout_active($uid, $layoutId);
            return ['layout' => $v['layout'], 'settings' => $v['settings']];
        };
        $r = ['ok' => false, 'errors' => ['Unknown action']];
        if ($act === 'create') {
            $r = dashboard_template_create($meta + $fromLayout((int)($_POST['layout_id'] ?? 0)), $actor);
            $flash = $r['ok'] ? 'Template created.' : null;
        } elseif ($act === 'update_meta' && ($t = dashboard_template_row($tid))) {
            $r = dashboard_template_update($tid, $meta + ['layout' => json_decode($t['layout_json'], true), 'settings' => json_decode($t['settings_json'], true)], $actor);
            $flash = $r['ok'] ? 'Template updated. Copies users already made are unchanged.' : null;
        } elseif ($act === 'update_layout' && ($t = dashboard_template_row($tid))) {
            $r = dashboard_template_update($tid, ['name' => $t['name'], 'description' => $t['description'], 'roles' => array_filter(explode(',', (string)$t['roles'])),
                                                  'new_user_default' => (bool)$t['new_user_default'], 'locked' => json_decode((string)$t['locked_json'], true)]
                                                 + $fromLayout((int)($_POST['layout_id'] ?? 0)), $actor);
            $flash = $r['ok'] ? 'Template layout replaced (new version). Copies users already made are unchanged.' : null;
        } elseif ($act === 'restore') {
            $r = dashboard_template_restore($tid, (int)($_POST['version'] ?? 0), $actor);
            $flash = $r['ok'] ? 'Earlier version restored as a new version.' : null;
        } elseif ($act === 'delete') {
            $r = dashboard_template_delete($tid);
            $flash = $r['ok'] ? 'Template deleted. Copies users made are kept.' : null;
        }
        if (!$r['ok']) {
            $errors = $r['errors'];
        } else {
            $_SESSION['dash_tpl_flash'] = $flash;
            header('Location: /dashboard_templates.php' . ($act !== 'delete' && $tid ? '?edit=' . $tid : ''));
            exit;
        }
    }
}
if (!empty($_SESSION['dash_tpl_flash'])) {
    $flash = $_SESSION['dash_tpl_flash'];
    unset($_SESSION['dash_tpl_flash']);
}

$templates = dashboard_templates_list();
$myLayouts = dashboard_layouts_list($uid);
$reg = dashboard_widget_registry();
$edit = isset($_GET['edit']) ? dashboard_template_row((int)$_GET['edit']) : null;
$csrf = csrf_token();
$roleLabel = ['admin' => 'Administrators', 'technician' => 'Technicians', 'readonly' => 'Read-only users'];
$layoutOptions = function () use ($myLayouts, $h) {
    $o = '<option value="0">Default (built-in)</option>';
    foreach ($myLayouts as $l) { $o .= '<option value="' . (int)$l['id'] . '">' . $h($l['name']) . '</option>'; }
    return $o;
};

$page_title = 'Dashboard templates';
include __DIR__ . '/inc/header.php';
?>
<div class="page-header"><h1>Dashboard templates</h1>
  <p class="page-description">Starting layouts for each role. A template holds widget positions and options only; every widget still shows each person
    only what they may see. Users copy a template and change their copy; updating a template never overwrites those copies.</p></div>

<?php if ($flash): ?><div class="alert alert-success py-2" role="status"><?= $h($flash) ?></div><?php endif; ?>
<?php if ($errors): ?><div class="alert alert-danger py-2" role="alert"><?= $h(implode(' ', $errors)) ?></div><?php endif; ?>

<section class="card mb-3" aria-labelledby="tpl-list">
  <div class="card-header"><h2 class="section-title mb-0" id="tpl-list">Templates</h2></div>
  <?php if (!$templates): ?><div class="card-body text-muted">No templates yet. Without one, everyone starts from the built-in default layout.</div><?php else: ?>
  <div class="table-responsive"><table class="table mb-0">
    <thead><tr><th scope="col">Template</th><th scope="col">Starting layout for</th><th scope="col">Locked widgets</th><th scope="col">Version</th><th scope="col">Last change</th><th scope="col"><span class="visually-hidden">Actions</span></th></tr></thead>
    <tbody>
    <?php foreach ($templates as $t): ?>
      <tr>
        <td><span class="fw-medium"><?= $h($t['name']) ?></span><?php if ($t['description']): ?><div class="small text-muted"><?= $h($t['description']) ?></div><?php endif; ?></td>
        <td><?= $t['roles'] ? $h(implode(', ', array_map(fn($r) => $roleLabel[$r] ?? $r, $t['roles']))) : '<span class="text-muted">-</span>' ?>
          <?php if ($t['new_user_default']): ?><span class="status-badge tone-info">Everyone else</span><?php endif; ?></td>
        <td><?= count($t['locked']) ?></td>
        <td>v<?= $h((int)$t['version']) ?></td>
        <td class="small"><?= $h($t['updated_by'] ?? '') ?> · <?= $h($t['updated_at']) ?></td>
        <td class="text-end"><a class="btn btn-sm btn-secondary" href="/dashboard_templates.php?edit=<?= (int)$t['id'] ?>">Edit</a></td>
      </tr>
    <?php endforeach; ?>
    </tbody></table></div>
  <?php endif; ?>
</section>

<?php if ($edit):
  $eLayout = json_decode((string)$edit['layout_json'], true);
  $eLocked = (array)json_decode((string)$edit['locked_json'], true);
  $eRoles = array_filter(explode(',', (string)$edit['roles'])); ?>
<section class="card mb-3" aria-labelledby="tpl-edit">
  <div class="card-header d-flex align-items-center"><h2 class="section-title mb-0" id="tpl-edit">Edit “<?= $h($edit['name']) ?>” (v<?= $h((int)$edit['version']) ?>)</h2>
    <a class="small ms-auto" href="/dashboard_templates.php">Close</a></div>
  <div class="card-body">
    <form method="post" class="vstack gap-3 content-narrow">
      <input type="hidden" name="csrf" value="<?= $h($csrf) ?>"><input type="hidden" name="action" value="update_meta"><input type="hidden" name="template_id" value="<?= (int)$edit['id'] ?>">
      <div><label class="form-label" for="e-name">Name</label><input class="form-control" id="e-name" name="name" maxlength="64" required value="<?= $h($edit['name']) ?>"></div>
      <div><label class="form-label" for="e-desc">Description</label><input class="form-control" id="e-desc" name="description" maxlength="255" value="<?= $h($edit['description']) ?>"></div>
      <fieldset><legend class="form-label fs-6">Starting layout for</legend>
        <?php foreach ($roleLabel as $rk => $rl): ?><div class="form-check form-check-inline"><input class="form-check-input" type="checkbox" name="roles[]" value="<?= $rk ?>" id="e-r-<?= $rk ?>" <?= in_array($rk, $eRoles, true) ? 'checked' : '' ?>><label class="form-check-label" for="e-r-<?= $rk ?>"><?= $rl ?></label></div><?php endforeach; ?>
        <div class="form-check"><input class="form-check-input" type="checkbox" name="new_user_default" value="1" id="e-nud" <?= (int)$edit['new_user_default'] ? 'checked' : '' ?>><label class="form-check-label" for="e-nud">Also for every role without its own template</label></div>
        <div class="form-text">A role can have one template; choosing a role here removes it from any other template.</div></fieldset>
      <fieldset><legend class="form-label fs-6">Lock widgets (users' copies keep them in place and cannot hide them)</legend>
        <?php foreach ((array)($eLayout['lg'] ?? []) as $it): ?><div class="form-check form-check-inline"><input class="form-check-input" type="checkbox" name="locked[]" value="<?= $h($it['id']) ?>" id="e-l-<?= $h($it['id']) ?>" <?= in_array($it['id'], $eLocked, true) ? 'checked' : '' ?>><label class="form-check-label" for="e-l-<?= $h($it['id']) ?>"><?= $h(($it['config']['title'] ?? '') ?: ($reg[$it['type']]['name'] ?? $it['type'])) ?></label></div><?php endforeach; ?>
      </fieldset>
      <div><button class="btn btn-primary" type="submit">Save as new version</button></div>
    </form>
    <hr>
    <form method="post" class="d-flex flex-wrap gap-2 align-items-end content-narrow">
      <input type="hidden" name="csrf" value="<?= $h($csrf) ?>"><input type="hidden" name="action" value="update_layout"><input type="hidden" name="template_id" value="<?= (int)$edit['id'] ?>">
      <div><label class="form-label" for="e-layout">Replace the layout with one of mine</label><select class="form-select" id="e-layout" name="layout_id"><?= $layoutOptions() ?></select></div>
      <button class="btn btn-secondary" type="submit">Replace layout</button>
    </form>
    <h3 class="h6 mt-4">Versions</h3>
    <div class="table-responsive"><table class="table table-sm mb-2"><thead><tr><th scope="col">Version</th><th scope="col">Name</th><th scope="col">By</th><th scope="col">When</th><th scope="col"><span class="visually-hidden">Restore</span></th></tr></thead><tbody>
      <?php foreach (dashboard_template_versions((int)$edit['id']) as $ver): ?>
        <tr><td>v<?= $h((int)$ver['version']) ?></td><td><?= $h($ver['name']) ?></td><td><?= $h($ver['created_by']) ?></td><td class="small"><?= $h($ver['created_at']) ?></td>
          <td class="text-end"><?php if ((int)$ver['version'] !== (int)$edit['version']): ?><form method="post" class="d-inline"><input type="hidden" name="csrf" value="<?= $h($csrf) ?>"><input type="hidden" name="action" value="restore"><input type="hidden" name="template_id" value="<?= (int)$edit['id'] ?>"><input type="hidden" name="version" value="<?= (int)$ver['version'] ?>"><button class="btn btn-sm btn-secondary" type="submit">Restore</button></form><?php else: ?><span class="small text-muted">current</span><?php endif; ?></td></tr>
      <?php endforeach; ?>
    </tbody></table></div>
    <form method="post" data-confirm="Delete the template &quot;<?= $h($edit['name']) ?>&quot;? Copies users already made are kept." data-confirm-danger>
      <input type="hidden" name="csrf" value="<?= $h($csrf) ?>"><input type="hidden" name="action" value="delete"><input type="hidden" name="template_id" value="<?= (int)$edit['id'] ?>">
      <button class="btn btn-outline-danger btn-sm" type="submit">Delete template</button>
    </form>
  </div>
</section>
<?php endif; ?>

<section class="card" aria-labelledby="tpl-new">
  <div class="card-header"><h2 class="section-title mb-0" id="tpl-new">New template</h2></div>
  <div class="card-body">
    <form method="post" class="vstack gap-3 content-narrow">
      <input type="hidden" name="csrf" value="<?= $h($csrf) ?>"><input type="hidden" name="action" value="create">
      <div><label class="form-label" for="n-layout">Start from</label><select class="form-select" id="n-layout" name="layout_id"><?= $layoutOptions() ?></select>
        <div class="form-text">Arrange a layout on the dashboard first, then make it a template here. Customer filters are not copied.</div></div>
      <div><label class="form-label" for="n-name">Name</label><input class="form-control" id="n-name" name="name" maxlength="64" required placeholder="e.g. Security Analyst"></div>
      <div><label class="form-label" for="n-desc">Description</label><input class="form-control" id="n-desc" name="description" maxlength="255"></div>
      <fieldset><legend class="form-label fs-6">Starting layout for</legend>
        <?php foreach ($roleLabel as $rk => $rl): ?><div class="form-check form-check-inline"><input class="form-check-input" type="checkbox" name="roles[]" value="<?= $rk ?>" id="n-r-<?= $rk ?>"><label class="form-check-label" for="n-r-<?= $rk ?>"><?= $rl ?></label></div><?php endforeach; ?>
        <div class="form-check"><input class="form-check-input" type="checkbox" name="new_user_default" value="1" id="n-nud"><label class="form-check-label" for="n-nud">Also for every role without its own template</label></div></fieldset>
      <div><button class="btn btn-primary" type="submit">Create template</button></div>
    </form>
  </div>
</section>
<?php include __DIR__ . '/inc/footer.php'; ?>
